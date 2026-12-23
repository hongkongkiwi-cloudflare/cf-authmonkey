use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::anyhow;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::crypto;
use crate::oauth;
use crate::store::{SessionUser, Store, StoreError};
use crate::templates::{HomeTpl, LoginTpl, LogoutTpl, MessageTpl, SignedOutTpl, TotpTpl};

pub const CSRF_COOKIE: &str = "am_csrf";
pub const IMPERSONATOR_COOKIE: &str = "am_impersonator";
pub(crate) const TOTP_COOKIE: &str = "am_totp";
const TOTP_PENDING_TTL: Duration = Duration::from_secs(300);
pub(crate) const LOGIN_CSRF_TTL: Duration = Duration::from_secs(15 * 60);
const OAUTH_STATE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_LOGIN_BODY: usize = 16 * 1024;
const MAX_PASSWORD_LEN: usize = 1024;
/// Cap concurrent Argon2 runs: each burns ~19 MiB, and the box this runs on
/// may have very little memory to spare.
const MAX_HASH_CONCURRENCY: usize = 4;
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const CSP_TURNSTILE: &str = "default-src 'none'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; style-src 'self'; connect-src 'self' https://challenges.cloudflare.com; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
pub const CF_AUTH_COOKIE: &str = "CF_Authorization";

pub struct App {
    pub cfg: Config,
    pub store: Arc<Store>,
    pub cache: crate::cache::Cache,
    /// PHC hash of a random throwaway password. It is verified against when
    /// the submitted username does not exist, so response timing does not
    /// reveal whether an account exists.
    pub dummy_hash: String,
    pub hash_permits: Arc<Semaphore>,
    pub http: ureq::Agent,
    pub discovery: oauth::Discovery,
    /// Per-process key sealing stateless pending-TOTP login tokens.
    pub pending_key: Vec<u8>,
    /// WebAuthn relying party; None unless passkeys are enabled.
    pub wa: Option<webauthn_rs::prelude::Webauthn>,
    /// In-flight passkey ceremonies, keyed by a random token.
    pub wa_states: std::sync::Mutex<std::collections::HashMap<String, crate::passkey::WaState>>,
    pub requests: AtomicU64,
    pub started_at: i64,
}

pub fn build_app(cfg: Config, store: Arc<Store>) -> anyhow::Result<App> {
    let webauthn = crate::passkey::build_webauthn(&cfg)?;
    let dummy = crypto::random_token()?;
    let pending_hex =
        store.kv_get_or_init("cookie_hmac_key", &crypto::hex(&crypto::random_token()?))?;
    let pending_key = crypto::unhex(&pending_hex)
        .filter(|b| b.len() == 32)
        .unwrap_or_else(|| {
            crypto::random_token()
                .map(|b| b.to_vec())
                .unwrap_or_default()
        });
    let cache = crate::cache::Cache::from_config(cfg.cache.as_ref())?;
    let app = App {
        dummy_hash: crypto::hash_password(&dummy)?,
        cfg,
        store,
        cache,
        hash_permits: Arc::new(Semaphore::new(MAX_HASH_CONCURRENCY)),
        http: ureq::AgentBuilder::new()
            .timeout_read(Duration::from_secs(10))
            .timeout_write(Duration::from_secs(10))
            .build(),
        discovery: oauth::Discovery::new(),
        pending_key,
        wa: webauthn,
        wa_states: std::sync::Mutex::new(std::collections::HashMap::new()),
        requests: AtomicU64::new(0),
        started_at: crate::now(),
    };
    crate::issuer::sync_config_clients(&app.cfg, &app.store);
    Ok(app)
}

pub fn router(app: App) -> Router {
    let csp = if app.cfg.security.turnstile_enabled() {
        CSP_TURNSTILE
    } else {
        CSP
    };
    let state = Arc::new(app);
    let track = Arc::clone(&state);
    Router::new()
        .route("/", get(root))
        .route("/apps", get(apps_launcher))
        .route("/login", get(login_get).post(login_post))
        .route("/login/oauth/{id}", get(oauth_begin))
        .route("/login/oauth/{id}/callback", get(oauth_callback))
        .route(
            "/login/totp",
            get(totp_challenge_get).post(totp_challenge_post),
        )
        .route("/logout", get(logout_get).post(logout_post))
        .route(
            "/login/reset",
            get(crate::selfservice::reset_get).post(crate::selfservice::reset_post),
        )
        .route(
            "/reset/{token}",
            get(crate::selfservice::reset_form_get).post(crate::selfservice::reset_form_post),
        )
        .route(
            "/authorize",
            get(crate::issuer::authorize_get).post(crate::issuer::authorize_post),
        )
        .route(
            "/token",
            post(crate::issuer::token).options(crate::issuer::cors_preflight),
        )
        .route(
            "/.well-known/jwks.json",
            get(crate::issuer::jwks).options(crate::issuer::cors_preflight),
        )
        .route("/account/passkeys", get(crate::passkey::passkeys_page))
        .route(
            "/account/passkeys/start",
            post(crate::passkey::register_start),
        )
        .route(
            "/account/passkeys/finish",
            post(crate::passkey::register_finish),
        )
        .route(
            "/account/passkeys/delete",
            post(crate::passkey::passkey_delete),
        )
        .route("/login/passkey", get(crate::passkey::passkey_login_page))
        .route("/login/passkey/start", post(crate::passkey::login_start))
        .route("/login/passkey/finish", post(crate::passkey::login_finish))
        .route(
            "/login/otp",
            get(crate::selfservice::otp_page).post(crate::selfservice::otp_request),
        )
        .route("/login/otp/verify", post(crate::selfservice::otp_verify))
        .route("/admin", get(crate::admin::admin_page))
        .route("/admin/groups", post(crate::admin::groups_post))
        .route("/admin/clients", post(crate::admin::clients_post))
        .route(
            "/admin/service-tokens/create",
            post(crate::admin::admin_service_token_create),
        )
        .route(
            "/admin/service-tokens/delete",
            post(crate::admin::admin_service_token_delete),
        )
        .route(
            "/admin/api-tokens/create",
            post(crate::admin::admin_api_token_create),
        )
        .route(
            "/admin/api-tokens/delete",
            post(crate::admin::admin_api_token_delete),
        )
        .route("/admin/keys/rotate", post(crate::admin::admin_key_rotate))
        .route("/admin/users/create", post(crate::admin::users_create))
        .route("/admin/users/delete", post(crate::admin::users_delete))
        .route("/admin/users/password", post(crate::admin::users_password))
        .route("/admin/users/toggle", post(crate::admin::users_toggle))
        .route(
            "/admin/users/mfa-reset",
            post(crate::admin::users_mfa_reset),
        )
        .route("/admin/users/unlock", post(crate::admin::users_unlock))
        .route("/admin/users/revoke", post(crate::admin::users_revoke))
        .route("/admin/users/profile", post(crate::admin::users_profile))
        .route(
            "/admin/users/impersonate",
            post(crate::admin::users_impersonate),
        )
        .route(
            "/admin/users/required-actions",
            post(crate::admin::users_required_actions),
        )
        .route(
            "/admin/invitations/create",
            post(crate::admin::admin_invite_post),
        )
        .route(
            "/admin/users/passkey-delete",
            post(crate::admin::users_passkey_delete),
        )
        .route(
            "/admin/users/identity-unlink",
            post(crate::admin::users_identity_unlink),
        )
        .route(
            "/admin/users/app-revoke",
            post(crate::admin::users_app_revoke),
        )
        .route(
            "/admin/users/{username}",
            get(crate::admin::admin_user_page),
        )
        .route("/api/admin/v1/openapi.json", get(crate::api::openapi))
        .route(
            "/api/admin/v1/users",
            get(crate::api::list_users).post(crate::api::create_user),
        )
        .route(
            "/api/admin/v1/users/{username}",
            get(crate::api::get_user)
                .patch(crate::api::update_user)
                .delete(crate::api::delete_user),
        )
        .route(
            "/api/admin/v1/users/{username}/password",
            post(crate::api::user_password),
        )
        .route(
            "/api/admin/v1/users/{username}/mfa-reset",
            post(crate::api::user_mfa_reset),
        )
        .route(
            "/api/admin/v1/users/{username}/unlock",
            post(crate::api::user_unlock),
        )
        .route(
            "/api/admin/v1/users/{username}/sessions-revoke",
            post(crate::api::user_revoke_sessions),
        )
        .route(
            "/api/admin/v1/users/{username}/impersonate",
            post(crate::api::user_impersonate),
        )
        .route("/api/admin/v1/audit", get(crate::api::audit))
        .route("/api/admin/v1/clients", get(crate::api::list_clients))
        .route(
            "/api/admin/v1/clients/{id}",
            axum::routing::delete(crate::api::delete_client),
        )
        .route(
            "/api/admin/v1/clients/{id}/rotate-secret",
            post(crate::api::rotate_client_secret),
        )
        .route(
            "/api/admin/v1/webhooks",
            get(crate::api::list_webhooks).post(crate::api::create_webhook),
        )
        .route(
            "/api/admin/v1/webhooks/{id}",
            axum::routing::delete(crate::api::delete_webhook),
        )
        .route(
            "/api/admin/v1/webhooks/{id}/test",
            post(crate::api::test_webhook),
        )
        .route("/api/admin/v1/keys", get(crate::api::list_keys))
        .route("/api/admin/v1/keys/rotate", post(crate::api::rotate_keys))
        .route(
            "/api/admin/v1/api-tokens",
            get(crate::api::list_api_tokens).post(crate::api::create_api_token),
        )
        .route(
            "/api/admin/v1/api-tokens/{id}",
            axum::routing::delete(crate::api::delete_api_token),
        )
        .route(
            "/api/admin/v1/service-tokens",
            get(crate::api::list_service_tokens).post(crate::api::create_service_token),
        )
        .route(
            "/api/admin/v1/service-tokens/{id}",
            axum::routing::delete(crate::api::delete_service_token),
        )
        .route(
            "/par",
            post(crate::issuer::par).options(crate::issuer::cors_preflight),
        )
        .route(
            "/device_authorization",
            post(crate::issuer::device_authorization).options(crate::issuer::cors_preflight),
        )
        .route(
            "/device",
            get(crate::issuer::device_get).post(crate::issuer::device_post),
        )
        .route(
            "/introspect",
            post(crate::issuer::introspect).options(crate::issuer::cors_preflight),
        )
        .route(
            "/revoke",
            post(crate::issuer::revoke).options(crate::issuer::cors_preflight),
        )
        .route(
            "/userinfo",
            get(crate::issuer::userinfo)
                .post(crate::issuer::userinfo)
                .options(crate::issuer::cors_preflight),
        )
        .route(
            "/register",
            post(crate::issuer::register).options(crate::issuer::cors_preflight),
        )
        .route(
            "/register/{client_id}",
            get(crate::issuer::dcr_get)
                .put(crate::issuer::dcr_put)
                .delete(crate::issuer::dcr_delete)
                .options(crate::issuer::cors_preflight),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::issuer::metadata).options(crate::issuer::cors_preflight),
        )
        .route(
            "/.well-known/openid-configuration",
            get(crate::issuer::metadata).options(crate::issuer::cors_preflight),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::issuer::protected_resource_metadata).options(crate::issuer::cors_preflight),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*path}",
            get(crate::issuer::protected_resource_metadata_subpath)
                .options(crate::issuer::cors_preflight),
        )
        .route(
            "/cdn-cgi/access/certs",
            get(crate::issuer::jwks).options(crate::issuer::cors_preflight),
        )
        .route("/cdn-cgi/access/logout", get(access_logout_get))
        .route("/cdn-cgi/access/get-identity", get(access_get_identity))
        .route("/account", get(crate::selfservice::account))
        .route("/account/password", post(crate::selfservice::password_post))
        .route(
            "/account/sessions/revoke",
            post(crate::selfservice::session_revoke_post),
        )
        .route(
            "/account/sessions/revoke-others",
            post(crate::selfservice::logout_everywhere_post),
        )
        .route(
            "/account/apps/revoke",
            post(crate::selfservice::app_revoke_post),
        )
        .route(
            "/account/identities/unlink",
            post(crate::selfservice::unlink_post),
        )
        .route("/account/totp", get(crate::selfservice::totp_setup))
        .route(
            "/account/totp/enable",
            post(crate::selfservice::totp_enable),
        )
        .route(
            "/account/totp/disable",
            post(crate::selfservice::totp_disable),
        )
        .route(
            "/account/totp/recovery",
            post(crate::selfservice::totp_recovery_post),
        )
        .route("/account/profile", post(crate::selfservice::profile_post))
        .route(
            "/account/verify-email",
            post(crate::selfservice::account_verify_email),
        )
        .route(
            "/verify-email/{token}",
            get(crate::selfservice::verify_email_get),
        )
        .route("/account/export", get(crate::selfservice::account_export))
        .route(
            "/account/delete",
            post(crate::selfservice::account_delete_post),
        )
        .route("/account/required", get(crate::selfservice::required_page))
        .route(
            "/account/required/accept-terms",
            post(crate::selfservice::required_accept_terms),
        )
        .route(
            "/account/impersonate/stop",
            post(crate::selfservice::impersonate_stop),
        )
        .route(
            "/invite/{token}",
            get(crate::selfservice::invite_get).post(crate::selfservice::invite_post),
        )
        .route(
            "/login/magic",
            get(crate::selfservice::magic_get).post(crate::selfservice::magic_post),
        )
        .route("/magic/{token}", get(crate::selfservice::magic_redeem))
        .route("/api/verify", get(verify))
        .route("/healthz", get(healthz))
        .route("/livez", get(livez))
        .route("/readyz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/style.css", get(style_css))
        .route("/passkey-login.js", get(passkey_login_js))
        .route("/passkeys.js", get(passkeys_js))
        .route("/admin.js", get(admin_js))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            crate::security::geo_ip_gate,
        ))
        .layer(DefaultBodyLimit::max(MAX_LOGIN_BODY))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(csp),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            Duration::from_secs(20),
        ))
        .layer(axum::middleware::from_fn(
            move |mut req: axum::extract::Request, next: axum::middleware::Next| {
                let track = Arc::clone(&track);
                async move {
                    track.requests.fetch_add(1, Ordering::Relaxed);
                    let rid = req
                        .headers()
                        .get("x-request-id")
                        .and_then(|v| v.to_str().ok())
                        .filter(|v| {
                            !v.is_empty()
                                && v.len() <= 128
                                && v.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
                        })
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            let raw = crypto::random_token().unwrap_or_default();
                            crypto::hex(&raw)[..16.min(raw.len() * 2)].to_string()
                        });
                    if let Ok(v) = HeaderValue::from_str(&rid) {
                        req.headers_mut()
                            .insert(HeaderName::from_static("x-request-id"), v.clone());
                    }
                    let mut resp = next.run(req).await;
                    if let Ok(v) = HeaderValue::from_str(&rid) {
                        resp.headers_mut()
                            .insert(HeaderName::from_static("x-request-id"), v);
                    }
                    resp
                }
            },
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve(cfg: Config) -> anyhow::Result<()> {
    let store = Arc::new(Store::from_config(&cfg)?);
    let app = build_app(cfg.clone(), Arc::clone(&store))?;
    let maint_store = Arc::clone(&store);
    let maint_cfg = cfg.clone();
    let _ = crate::webhooks::init_cursor(&store);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        let mut webhook_tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let now = crate::now();
                    if let Err(e) = maint_store.purge_expired_sessions(now) {
                        tracing::warn!(error = %format!("{e:#}"), "maintenance: purge sessions failed");
                    }
                    if let Err(e) = maint_store.purge_oauth(now) {
                        tracing::warn!(error = %format!("{e:#}"), "maintenance: purge oauth failed");
                    }
                    if let Err(e) = maint_store.purge_throttles(now - 7 * 86400) {
                        tracing::warn!(error = %format!("{e:#}"), "maintenance: purge throttles failed");
                    }
                    if let Err(e) = maint_store.purge_new_state(now) {
                        tracing::warn!(error = %format!("{e:#}"), "maintenance: purge invitations/verifications failed");
                    }
                    if maint_cfg.audit_retention_days > 0
                        && let Err(e) =
                            maint_store.prune_audit(now - (maint_cfg.audit_retention_days * 86400) as i64)
                    {
                        tracing::warn!(error = %format!("{e:#}"), "maintenance: prune audit failed");
                    }
                }
                _ = webhook_tick.tick() => {
                    let s = Arc::clone(&maint_store);
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Err(e) = crate::webhooks::dispatch_once(&s) {
                            tracing::warn!(error = %format!("{e:#}"), "webhooks: dispatch failed");
                        }
                    }).await;
                }
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    tracing::info!(
        listen = %cfg.listen,
        database = %cfg.database.display(),
        public_url = %cfg.public_url,
        "authmonkey listening"
    );
    axum::serve(listener, router(app))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                let _ = s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutdown signal received");
}

// ---- error handling ----

pub struct AppError(anyhow::Error);

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!(error = %format!("{:#}", self.0), "request failed");
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
    }
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        Self(e.into())
    }
}

impl From<tokio::task::JoinError> for AppError {
    fn from(e: tokio::task::JoinError) -> Self {
        Self(anyhow!("{e}"))
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        Self(e)
    }
}

// ---- shared helpers ----

pub(crate) async fn current_session(
    app: &App,
    jar: &CookieJar,
) -> Result<Option<(SessionUser, Vec<u8>)>, AppError> {
    let Some(token_hex) = jar.get(app.cfg.cookie_name()).map(|c| c.value().to_owned()) else {
        return Ok(None);
    };
    let Some(token) = crypto::unhex(&token_hex) else {
        return Ok(None);
    };
    if token.len() != 32 {
        return Ok(None);
    }
    let hash = crypto::token_hash(&token).to_vec();
    let now = crate::now();
    let user = app
        .store
        .session_user_idle(&hash, now, app.cfg.session_idle_secs())?;
    if user.is_some() {
        app.store.touch_session(&hash, now)?;
    }
    Ok(user.map(|u| (u, hash)))
}

pub(crate) fn page<T: askama::Template>(tpl: T, status: StatusCode) -> Result<Response, AppError> {
    let body = tpl
        .render()
        .map_err(|e| AppError(anyhow!("render template: {e}")))?;
    let mut resp = (status, Html(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn remote_ip(headers: &HeaderMap) -> String {
    let ip = crate::security::client_ip(headers, &crate::config::SecurityConfig::default());
    if ip.is_empty() {
        "direct".to_owned()
    } else {
        ip
    }
}

pub(crate) fn ip_throttle_key(headers: &HeaderMap) -> Option<String> {
    let ip = remote_ip(headers);
    (ip != "direct").then(|| format!("ip:{ip}"))
}

pub(crate) fn auth_cookie(
    cfg: &Config,
    name: &str,
    value: &str,
    max_age: Duration,
) -> Cookie<'static> {
    let mut b = Cookie::build((name.to_owned(), value.to_owned()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(cookie::time::Duration::seconds(max_age.as_secs() as i64));
    // A cookie `Domain` attribute must be a DNS name; on IP-only hosts the
    // cookie stays host-only, which is what browsers accept.
    if let Some(domain) = cfg
        .cookie_domain()
        .filter(|d| !crate::config::is_ip_literal(d))
    {
        b = b.domain(domain.to_owned());
    }
    if cfg.secure() {
        b = b.secure(true);
    }
    b.build()
}

pub(crate) fn unset_cookie(cfg: &Config, name: &str) -> Cookie<'static> {
    let mut b = Cookie::build((name.to_owned(), ""))
        .path("/")
        .http_only(true)
        .max_age(cookie::time::Duration::seconds(0));
    // A cookie `Domain` attribute must be a DNS name; on IP-only hosts the
    // cookie stays host-only, which is what browsers accept.
    if let Some(domain) = cfg
        .cookie_domain()
        .filter(|d| !crate::config::is_ip_literal(d))
    {
        b = b.domain(domain.to_owned());
    }
    if cfg.secure() {
        b = b.secure(true);
    }
    b.build()
}

/// Validate a post-login redirect target. Relative paths on our own origin
/// are fine. Absolute URLs must point at the cookie domain (or a subdomain of
/// it) — the session cookie only reaches that domain anyway, so anything
/// else is either broken or an open redirect. Control characters are
/// rejected outright so `rd` can never smuggle a header into the response.
pub fn safe_rd(rd: &str, cookie_domain: Option<&str>) -> String {
    if rd.is_empty() || rd.len() > 2048 {
        return "/".into();
    }
    if rd.bytes().any(|b| b < 0x21 || b == 0x7f) || rd.contains('\\') {
        return "/".into();
    }
    if rd.starts_with('/') && !rd.starts_with("//") && !rd.starts_with("/\\") {
        return rd.to_string();
    }
    let Some(domain) = cookie_domain else {
        return "/".into();
    };
    let Some((scheme, rest)) = rd.split_once("://") else {
        return "/".into();
    };
    if scheme != "http" && scheme != "https" {
        return "/".into();
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    // Never accept userinfo or backslashes in the authority; browsers treat
    // backslash as a path separator in special schemes, which turns
    // `https://evil\@app.example.com` into a host of `evil`.
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return "/".into();
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        let Some(close) = stripped.find(']') else {
            return "/".into();
        };
        let after = &stripped[close + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return "/".into();
        }
        stripped[..close].to_ascii_lowercase()
    } else {
        authority
            .split_once(':')
            .map_or(authority, |(h, _)| h)
            .to_ascii_lowercase()
    };
    let domain = domain
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if crate::config::is_ip_literal(&domain) {
        if host == domain {
            rd.to_string()
        } else {
            "/".into()
        }
    } else if host == domain || host.ends_with(&format!(".{domain}")) {
        rd.to_string()
    } else {
        "/".into()
    }
}

pub(crate) fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

fn authority_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(rest[..end].to_ascii_lowercase())
}

fn authority_host(authority: &str) -> Option<String> {
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        return Some(authority[1..close].to_ascii_lowercase());
    }
    let host = authority.split(':').next().unwrap_or("");
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn same_origin(public_url: &str, origin: &str) -> bool {
    match (authority_of(public_url), authority_of(origin)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

// ---- handlers ----

async fn root(State(app): State<Arc<App>>, jar: CookieJar) -> Result<Response, AppError> {
    match current_session(&app, &jar).await? {
        Some((user, _)) => Ok(page(
            HomeTpl {
                username: &user.username,
            },
            StatusCode::OK,
        )?),
        None => Ok(Redirect::to("/login").into_response()),
    }
}

async fn apps_launcher(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let Some((user, _)) = current_session(&app, &jar).await? else {
        return Ok(Redirect::to("/login?rd=/apps").into_response());
    };
    let ip = crate::security::client_ip(&headers, &app.cfg.security);
    let country = crate::security::client_country(&headers, &app.cfg.security);
    let mtls_cn = crate::security::client_mtls_cn(&headers, &app.cfg.security);
    let ctx = crate::config::AccessContext {
        groups: &user.groups,
        email: &user.email,
        client_ip: &ip,
        country: &country,
        mtls_cn: mtls_cn.as_deref(),
        service_token_id: None,
    };
    let scheme = if app.cfg.public_url.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let mut apps = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for p in &app.cfg.policies {
        if p.host.starts_with("*.") || p.action.eq_ignore_ascii_case("block") {
            continue;
        }
        if !p.action.eq_ignore_ascii_case("bypass") && !p.evaluate(&ctx) {
            continue;
        }
        let host_lower = p.host.to_ascii_lowercase();
        if !seen.insert(host_lower) {
            continue;
        }
        let path_prefix = p.paths.first().map(String::as_str).unwrap_or("");
        apps.push(crate::templates::LauncherApp {
            host: p.host.clone(),
            url: format!("{scheme}://{}{path_prefix}", p.host),
            require_mfa: p.require_mfa.unwrap_or_else(|| app.cfg.mfa_required()),
        });
    }
    page(
        crate::templates::AppsTpl {
            username: &user.username,
            apps: &apps,
        },
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct RdQuery {
    pub rd: Option<String>,
    pub reauth: Option<String>,
}

async fn login_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(q): Query<RdQuery>,
) -> Result<Response, AppError> {
    let rd = safe_rd(q.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    if q.reauth.as_deref() != Some("1") && current_session(&app, &jar).await?.is_some() {
        return Ok(Redirect::to(&rd).into_response());
    }
    let csrf = crypto::hex(&crypto::random_token()?);
    let jar = jar.add(auth_cookie(&app.cfg, CSRF_COOKIE, &csrf, LOGIN_CSRF_TTL));
    let sources: Vec<crate::templates::SourceLink> = app
        .cfg
        .sources
        .iter()
        .map(|s| crate::templates::SourceLink {
            id: &s.id,
            label: &s.label,
        })
        .collect();
    let body = page(
        LoginTpl {
            rd: &rd,
            rd_enc: &percent_encode(&rd),
            csrf: &csrf,
            error: "",
            retry_secs: 0,
            sources: &sources,
            magic_enabled: app.cfg.magic_enabled(),
            passkey_enabled: app.cfg.passkeys_enabled(),
            otp_enabled: app.cfg.email_otp_enabled(),
            reset_enabled: app.cfg.password_reset_enabled(),
            turnstile_site_key: app.cfg.security.turnstile_site_key(),
        },
        StatusCode::OK,
    )?;
    Ok((jar, body).into_response())
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub rd: Option<String>,
    pub csrf: Option<String>,
    #[serde(rename = "cf-turnstile-response")]
    pub turnstile_response: Option<String>,
}

async fn login_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(mut form): Form<LoginForm>,
) -> Result<Response, AppError> {
    // Origin check on top of the CSRF token.
    if let Some(origin) = header_str(&headers, &header::ORIGIN)
        && !same_origin(&app.cfg.public_url, origin)
    {
        return Ok((StatusCode::BAD_REQUEST, "cross-origin form post").into_response());
    }
    // Double-submit CSRF token (cookie from GET /login vs form field).
    let csrf_ok = match (
        jar.get(CSRF_COOKIE).map(|c| c.value().to_owned()),
        form.csrf.as_deref(),
    ) {
        (Some(a), Some(b)) => bool::from(a.as_bytes().ct_eq(b.as_bytes())),
        _ => false,
    };
    if !csrf_ok {
        return Ok((StatusCode::BAD_REQUEST, "missing or invalid CSRF token").into_response());
    }

    let rd = safe_rd(form.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());

    // Optional Cloudflare Turnstile verification before credential check.
    let turnstile_ip = crate::security::client_ip(&headers, &app.cfg.security);
    if let Err(msg) = crate::security::verify_turnstile(
        app.cfg.security.turnstile.as_ref(),
        form.turnstile_response.as_deref(),
        &turnstile_ip,
    ) {
        let sources: Vec<crate::templates::SourceLink> = app
            .cfg
            .sources
            .iter()
            .map(|s| crate::templates::SourceLink {
                id: &s.id,
                label: &s.label,
            })
            .collect();
        return page(
            LoginTpl {
                rd: &rd,
                rd_enc: &percent_encode(&rd),
                csrf: form.csrf.as_deref().unwrap_or(""),
                error: msg,
                retry_secs: 0,
                sources: &sources,
                magic_enabled: app.cfg.magic_enabled(),
                passkey_enabled: app.cfg.passkeys_enabled(),
                otp_enabled: app.cfg.email_otp_enabled(),
                reset_enabled: app.cfg.password_reset_enabled(),
                turnstile_site_key: app.cfg.security.turnstile_site_key(),
            },
            StatusCode::BAD_REQUEST,
        );
    }

    let identifier = form.username.trim().to_lowercase();
    let now = crate::now();

    let known = if identifier.contains('@') {
        app.store
            .user_id_by_email(&identifier)?
            .map(|id| app.store.find_user_by_id(id))
            .transpose()?
            .flatten()
    } else {
        app.store.find_user(&identifier)?
    };
    // Both username and e-mail sign-in for the same account share one
    // throttle bucket; unknown identifiers use the submitted string.
    let throttle_key = known
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_else(|| identifier.clone());
    let ip_key = ip_throttle_key(&headers);

    if let Some(wait) = app.throttle_check_dist(&throttle_key, now)? {
        return Ok(locked_login_page(&app, &rd, form.csrf.as_deref(), wait));
    }
    if let Some(key) = &ip_key
        && let Some(wait) = app.throttle_check_dist(key, now)?
    {
        return Ok(message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign in",
            format!("Too many failed attempts from this address. Try again in {wait} seconds."),
        ));
    }

    let (hash, user_id, enabled) = match &known {
        Some(u) => (u.password_hash.clone(), Some(u.id), u.enabled),
        None => (app.dummy_hash.clone(), None, true),
    };
    if form.password.len() > MAX_PASSWORD_LEN {
        // Reject oversized input without spending an Argon2 run on it.
        return Ok(deny_login(
            &app,
            &headers,
            form,
            rd,
            identifier,
            throttle_key,
            ip_key,
            false,
        ));
    }

    let password = std::mem::take(&mut form.password);
    match verify_bounded(&app, password, &hash).await {
        Verify::Pass if user_id.is_some() && enabled => {
            let user_auth = known.as_ref().expect("checked above");
            app.store.throttle_clear(&throttle_key)?;
            if user_auth.totp_enabled {
                // Password verified; the factor challenge completes sign-in.
                let csrf = crypto::hex(&crypto::random_token()?);
                let pending = pending_mint(&app, user_auth.id, 0, &csrf, &rd)?;
                let jar = jar.add(auth_cookie(
                    &app.cfg,
                    TOTP_COOKIE,
                    &pending,
                    TOTP_PENDING_TTL,
                ));
                let body = page(
                    TotpTpl {
                        csrf: &csrf,
                        error: "",
                    },
                    StatusCode::OK,
                )?;
                return Ok((jar, body).into_response());
            }
            let id = user_id.expect("checked above");
            app.store.purge_expired_sessions(now)?;
            app.store.purge_oauth(now)?;
            if app.cfg.audit_retention_days > 0 {
                app.store
                    .prune_audit(now - (app.cfg.audit_retention_days * 86400) as i64)?;
            }
            let token = crypto::random_token()?;
            let token_hash = crypto::token_hash(&token).to_vec();
            let (ip, ua) = client_meta(&headers);
            app.store.create_session_full(
                id,
                &token_hash,
                now,
                app.cfg.session_ttl_secs as i64,
                "",
                &ip,
                &ua,
            )?;
            app.store.audit(
                "login_success",
                &user_auth.username,
                &remote_ip(&headers),
                "",
            )?;
            let jar = add_session_cookies(
                &app,
                jar,
                &token,
                &user_auth.username,
                &user_auth.display_name,
                &user_auth.email,
                now,
            );
            let target = post_login_target(&app, id, &rd)?;
            Ok((jar, Redirect::to(&target)).into_response())
        }
        Verify::Busy => Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in",
            "The server is busy right now. Wait a moment and try again.".into(),
        )),
        outcome => {
            let disabled = matches!(outcome, Verify::Pass) && known.is_some() && !enabled;
            Ok(deny_login(
                &app,
                &headers,
                form,
                rd,
                identifier,
                throttle_key,
                ip_key,
                disabled,
            ))
        }
    }
}

fn locked_login_page(app: &App, rd: &str, csrf: Option<&str>, wait: i64) -> Response {
    let sources: Vec<crate::templates::SourceLink> = app
        .cfg
        .sources
        .iter()
        .map(|s| crate::templates::SourceLink {
            id: &s.id,
            label: &s.label,
        })
        .collect();
    match page(
        LoginTpl {
            rd,
            rd_enc: &percent_encode(rd),
            csrf: csrf.unwrap_or(""),
            error: "",
            retry_secs: wait.max(1) as u64,
            sources: &sources,
            magic_enabled: app.cfg.magic_enabled(),
            passkey_enabled: app.cfg.passkeys_enabled(),
            otp_enabled: app.cfg.email_otp_enabled(),
            reset_enabled: app.cfg.password_reset_enabled(),
            turnstile_site_key: app.cfg.security.turnstile_site_key(),
        },
        StatusCode::TOO_MANY_REQUESTS,
    ) {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

/// Throttle bump, audit entry, and the login form again with a generic error.
/// Store failures are logged, never surfaced: an error response here would
/// leak service health into a guessing oracle.
#[allow(clippy::too_many_arguments)]
fn deny_login(
    app: &Arc<App>,
    headers: &HeaderMap,
    form: LoginForm,
    rd: String,
    identifier: String,
    throttle_key: String,
    ip_key: Option<String>,
    disabled: bool,
) -> Response {
    let now = crate::now();
    let _ = app.throttle_fail_dist(&throttle_key, now, 5, 15, 900);
    if let Some(key) = &ip_key {
        let _ = app.throttle_fail_dist(key, now, 30, 15, 900);
    }
    let detail = if disabled { "disabled" } else { "" };
    let _ = app
        .store
        .audit("login_failed", &identifier, &remote_ip(headers), detail);
    let csrf = form.csrf.clone().unwrap_or_default();
    let sources: Vec<crate::templates::SourceLink> = app
        .cfg
        .sources
        .iter()
        .map(|s| crate::templates::SourceLink {
            id: &s.id,
            label: &s.label,
        })
        .collect();
    match page(
        LoginTpl {
            rd: &rd,
            rd_enc: &percent_encode(&rd),
            csrf: &csrf,
            error: "Invalid username or password.",
            retry_secs: 0,
            sources: &sources,
            magic_enabled: app.cfg.magic_enabled(),
            passkey_enabled: app.cfg.passkeys_enabled(),
            otp_enabled: app.cfg.email_otp_enabled(),
            reset_enabled: app.cfg.password_reset_enabled(),
            turnstile_site_key: app.cfg.security.turnstile_site_key(),
        },
        StatusCode::UNAUTHORIZED,
    ) {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

impl App {
    /// Check both the primary store and optional distributed cache (Redis / Cloudflare KV)
    /// for an active rate-limit lockout.
    pub fn throttle_check_dist(
        &self,
        key: &str,
        now: i64,
    ) -> Result<Option<i64>, crate::store::StoreError> {
        if self.cache.is_enabled() {
            let lock_key = format!("throttle:lock:{key}");
            if let Ok(Some(until_str)) = self.cache.get(&lock_key)
                && let Ok(until) = until_str.parse::<i64>()
                && until > now
            {
                return Ok(Some(until - now));
            }
        }
        self.store.throttle_check(key, now)
    }

    /// Record a failed attempt in the primary store and, when configured, mirror the
    /// counter and lockout window into Redis / Cloudflare KV for multi-replica enforcement.
    pub fn throttle_fail_dist(
        &self,
        key: &str,
        now: i64,
        threshold: i64,
        base_secs: i64,
        max_secs: i64,
    ) -> Result<(), crate::store::StoreError> {
        self.store
            .throttle_fail_limit(key, now, threshold, base_secs, max_secs)?;
        if self.cache.is_enabled() {
            let cnt_key = format!("throttle:cnt:{key}");
            if let Ok(cnt) = self.cache.incr_ex(&cnt_key, 900)
                && cnt >= threshold
            {
                let exp = (cnt - threshold).clamp(0, 6) as u32;
                let wait = (base_secs * (1i64 << exp)).min(max_secs);
                let lock_key = format!("throttle:lock:{key}");
                let _ = self
                    .cache
                    .set_ex(&lock_key, &(now + wait).to_string(), wait as u64);
            }
        }
        Ok(())
    }

    /// Clear lockout state in both the primary store and optional distributed cache.
    pub fn throttle_clear_dist(&self, key: &str) -> Result<(), crate::store::StoreError> {
        if self.cache.is_enabled() {
            let _ = self.cache.del(&format!("throttle:cnt:{key}"));
            let _ = self.cache.del(&format!("throttle:lock:{key}"));
        }
        self.store.throttle_clear(key)
    }
}

pub enum Verify {
    Pass,
    Fail,
    Busy,
}

pub(crate) async fn verify_bounded(app: &App, password: String, phc: &str) -> Verify {
    let Ok(permit) = app.hash_permits.clone().try_acquire_owned() else {
        return Verify::Busy;
    };
    let phc = phc.to_owned();
    let ok = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        crypto::verify_password(password.as_bytes(), &phc)
    })
    .await
    .unwrap_or(false);
    if ok { Verify::Pass } else { Verify::Fail }
}

/// Where a freshly authenticated user should land: required actions first.
pub(crate) fn post_login_target(app: &App, user_id: i64, rd: &str) -> Result<String, AppError> {
    if app.store.list_required_actions(user_id)?.is_empty() {
        Ok(rd.to_string())
    } else {
        Ok("/account/required".to_string())
    }
}

/// Client IP and user agent from proxy headers for session metadata.
pub(crate) fn client_meta(headers: &HeaderMap) -> (String, String) {
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .unwrap_or("")
        .chars()
        .take(64)
        .collect();
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect();
    (ip, ua)
}

/// Hash a new password under the same concurrency cap as verification.
/// Returns None when all hashing slots are busy (caller answers 503).
pub(crate) async fn hash_bounded(app: &App, password: String) -> Option<String> {
    let permit = app.hash_permits.clone().try_acquire_owned().ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        crypto::hash_password(password.as_bytes()).ok()
    })
    .await
    .ok()
    .flatten()
}

/// Validate a new password against format, history and optional HIBP checks.
pub(crate) async fn validate_password_async(
    app: &Arc<App>,
    user_id: Option<i64>,
    password: String,
) -> Result<(), String> {
    let cfg = app.cfg.clone();
    let store = Arc::clone(&app.store);
    tokio::task::spawn_blocking(move || {
        let user = match user_id {
            Some(id) => store.find_user_by_id(id).ok().flatten(),
            None => None,
        };
        crate::password::validate_sync(&cfg, &store, user.as_ref(), &password)
    })
    .await
    .unwrap_or_else(|_| Err("password validation failed".into()))
}

// ---- external sign-in sources ----

pub(crate) fn message_page(status: StatusCode, title: &'static str, message: String) -> Response {
    match page(
        MessageTpl {
            title,
            message: &message,
        },
        status,
    ) {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

async fn oauth_begin(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Path(id): Path<String>,
    Query(q): Query<RdQuery>,
) -> Result<Response, AppError> {
    let rd = safe_rd(q.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    let Some(src) = app.cfg.source(&id).cloned() else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Sign in",
            "Unknown sign-in provider.".into(),
        ));
    };
    if std::env::var_os(&src.client_secret_env).is_none() {
        tracing::error!(source = %src.id, env = %src.client_secret_env, "OAuth source missing client secret");
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in",
            "This sign-in provider is not configured on the server.".into(),
        ));
    }
    let (url, state, verifier) = {
        let app2 = Arc::clone(&app);
        let s2 = src.clone();
        match tokio::task::spawn_blocking(move || {
            let e = oauth::resolve(&app2.http, &app2.discovery, &s2)?;
            let state = crypto::hex(&crypto::random_token()?);
            let verifier = oauth::new_verifier()?;
            let url = oauth::authorize_url(&app2.cfg, &s2, &e, &state, &verifier);
            Ok::<_, anyhow::Error>((url, state, verifier))
        })
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::error!(source = %src.id, error = %format!("{e:#}"), "OAuth source setup failed");
                return Ok(message_page(
                    StatusCode::BAD_GATEWAY,
                    "Sign in",
                    "This sign-in provider is currently unavailable.".into(),
                ));
            }
            Err(e) => return Err(AppError::from(e)),
        }
    };
    let payload = oauth::encode_state_cookie(&app.pending_key, &id, &state, &verifier, &rd);
    let jar = jar.add(auth_cookie(
        &app.cfg,
        oauth::OAUTH_COOKIE,
        &payload,
        OAUTH_STATE_TTL,
    ));
    Ok((jar, Redirect::to(url.as_str())).into_response())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

async fn oauth_callback(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    let Some(raw) = jar.get(oauth::OAUTH_COOKIE).map(|c| c.value().to_owned()) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Expired or missing sign-in attempt; start again.".into(),
        ));
    };
    let Some((cookie_id, state, verifier, rd)) = oauth::decode_state_cookie(&app.pending_key, &raw)
    else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Corrupt sign-in attempt; start again.".into(),
        ));
    };
    // The attempt cookie is single-use, whatever happens next.
    let jar = jar.remove(unset_cookie(&app.cfg, oauth::OAUTH_COOKIE));
    if cookie_id != id {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Provider mismatch; start again.".into(),
        ));
    }
    if let Some(err) = q.error {
        let detail = q.error_description.unwrap_or_else(|| err.clone());
        tracing::warn!(source = %id, error = %err, "upstream denied the sign-in");
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            format!("The provider refused the sign-in: {detail}"),
        ));
    }
    let (Some(code), Some(returned_state)) = (q.code, q.state) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Missing code or state.".into(),
        ));
    };
    if !bool::from(returned_state.as_bytes().ct_eq(state.as_bytes())) {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "State mismatch; start again.".into(),
        ));
    }
    let Some(src) = app.cfg.source(&id).cloned() else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Sign in",
            "Unknown sign-in provider.".into(),
        ));
    };

    let rd = safe_rd(&rd, app.cfg.cookie_domain());
    let outcome = {
        let app2 = Arc::clone(&app);
        let s2 = src.clone();
        tokio::task::spawn_blocking(move || {
            let e = oauth::resolve(&app2.http, &app2.discovery, &s2)?;
            let ident = oauth::exchange_and_identify(
                &app2.cfg,
                &app2.http,
                &s2,
                &e,
                &code,
                e.pkce.then_some(verifier.as_str()),
            )?;
            oauth::map_identity(&app2.store, &s2, &ident)
        })
        .await
        .map_err(AppError::from)?
    };

    match outcome {
        Ok(oauth::Mapped::User { user_id, username }) => {
            let now = crate::now();
            app.store.purge_expired_sessions(now)?;
            if app.cfg.audit_retention_days > 0 {
                app.store
                    .prune_audit(now - (app.cfg.audit_retention_days * 86400) as i64)?;
            }
            let token = crypto::random_token()?;
            let token_hash = crypto::token_hash(&token).to_vec();
            let (ip, ua) = client_meta(&headers);
            app.store.create_session_full(
                user_id,
                &token_hash,
                now,
                app.cfg.session_ttl_secs as i64,
                "",
                &ip,
                &ua,
            )?;
            app.store
                .audit("login_oauth_success", &username, &src.id, "")?;
            let (display_name, email) = app
                .store
                .find_user_by_id(user_id)?
                .map(|u| (u.display_name, u.email))
                .unwrap_or_default();
            let jar = add_session_cookies(&app, jar, &token, &username, &display_name, &email, now);
            let target = post_login_target(&app, user_id, rd.as_str())?;
            Ok((jar, Redirect::to(target.as_str())).into_response())
        }
        Ok(oauth::Mapped::Denied(reason)) => {
            app.store
                .audit("login_oauth_failed", "", &src.id, &reason)?;
            Ok(message_page(
                StatusCode::FORBIDDEN,
                "Sign in",
                format!("Sign-in with {} was refused: {reason}.", src.label),
            ))
        }
        Err(e) => {
            tracing::error!(source = %src.id, error = %format!("{e:#}"), "OAuth sign-in failed");
            let _ = app
                .store
                .audit("login_oauth_failed", "", &src.id, "upstream error");
            Ok(message_page(
                StatusCode::BAD_GATEWAY,
                "Sign in",
                "Sign-in with the provider failed; try again.".into(),
            ))
        }
    }
}

// ---- pending TOTP login tokens (stateless, per-process key) ----

pub(crate) struct PendingLogin {
    pub user_id: i64,
    pub tries: u32,
    pub csrf: String,
    pub rd: String,
}

fn pending_mint(
    app: &App,
    user_id: i64,
    tries: u32,
    csrf: &str,
    rd: &str,
) -> anyhow::Result<String> {
    let exp = crate::now() + 300;
    let payload = format!("{user_id}|{exp}|{tries}|{csrf}|{rd}");
    let b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let sig = crypto::hex(&crypto::hmac_sha256(&app.pending_key, b64.as_bytes()));
    Ok(format!("{b64}.{sig}"))
}

fn pending_parse(app: &App, value: &str) -> Option<PendingLogin> {
    let (b64, sig) = value.split_once('.')?;
    let expected = crypto::hex(&crypto::hmac_sha256(&app.pending_key, b64.as_bytes()));
    if !bool::from(sig.as_bytes().ct_eq(expected.as_bytes())) {
        return None;
    }
    let payload = URL_SAFE_NO_PAD.decode(b64).ok()?;
    let s = String::from_utf8(payload).ok()?;
    let mut it = s.splitn(5, '|');
    let user_id = it.next()?.parse().ok()?;
    let exp = it.next()?.parse::<i64>().ok()?;
    let tries = it.next()?.parse::<u32>().ok()?;
    let csrf = it.next()?.to_string();
    let rd = it.next().unwrap_or("/").to_string();
    if exp <= crate::now() || tries > 5 {
        return None;
    }
    Some(PendingLogin {
        user_id,
        tries,
        csrf,
        rd,
    })
}

#[derive(Deserialize)]
pub struct TotpForm {
    pub code: Option<String>,
    pub csrf: Option<String>,
}

async fn totp_challenge_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
) -> Result<Response, AppError> {
    let Some(pending) = jar
        .get(TOTP_COOKIE)
        .and_then(|c| pending_parse(&app, c.value()))
    else {
        return Ok(Redirect::to("/login").into_response());
    };
    page(
        TotpTpl {
            csrf: &pending.csrf,
            error: "",
        },
        StatusCode::OK,
    )
}

async fn totp_challenge_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<TotpForm>,
) -> Result<Response, AppError> {
    let Some(cookie_value) = jar.get(TOTP_COOKIE).map(|c| c.value().to_owned()) else {
        return Ok(Redirect::to("/login").into_response());
    };
    let Some(mut pending) = pending_parse(&app, &cookie_value) else {
        let jar = jar.remove(unset_cookie(&app.cfg, TOTP_COOKIE));
        let body = message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "This sign-in attempt expired; start again.".into(),
        );
        return Ok((jar, body).into_response());
    };
    if !f
        .csrf
        .as_deref()
        .is_some_and(|c| bool::from(c.as_bytes().ct_eq(pending.csrf.as_bytes())))
    {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let Some(user) = app.store.find_user_by_id(pending.user_id)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "Account not found.".into(),
        ));
    };
    if !user.enabled {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Sign in",
            "This account is disabled.".into(),
        ));
    }
    let Some(secret) = app.store.totp_secret_for(&user.username)? else {
        // Factor was disabled mid-flight; finish the sign-in without it.
        return finish_session(app, jar, headers, pending, user.id, user.username).await;
    };
    let now = crate::now();
    let totp_key = format!("totp:{}", user.username);
    if let Some(wait) = app.store.throttle_check(&totp_key, now)? {
        return Ok(message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign in",
            format!("Too many wrong codes. Try again in {wait} seconds."),
        ));
    }
    let code = f.code.unwrap_or_default();
    let mut factor_used = "";
    if let Some(step) = crypto::totp_match(&secret, &code, now)
        && app.store.consume_totp_step(&user.username, step as i64)?
    {
        factor_used = "totp";
    } else if let Some(hash) = crypto::recovery_code_hash(&code)
        && app.store.consume_recovery_code(user.id, &hash)?
    {
        factor_used = "recovery";
    }
    if !factor_used.is_empty() {
        let event = if factor_used == "recovery" {
            "login_recovery_success"
        } else {
            "login_totp_success"
        };
        app.store.audit(event, &user.username, "", "")?;
        return finish_session(app, jar, headers, pending, user.id, user.username).await;
    }
    let _ = app.store.throttle_fail_limit(&totp_key, now, 5, 15, 900);
    pending.tries += 1;
    let locked = app.store.throttle_check(&totp_key, now)?;
    if pending.tries >= 5 || locked.is_some() {
        let jar = jar.remove(unset_cookie(&app.cfg, TOTP_COOKIE));
        let _ = app
            .store
            .audit("login_totp_failed", &user.username, "", "locked out");
        let wait = locked.unwrap_or(1);
        let body = message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign in",
            format!("Too many wrong codes. Start the sign-in again in {wait} seconds."),
        );
        return Ok((jar, body).into_response());
    }
    let _ = app.store.audit("login_totp_failed", &user.username, "", "");
    let fresh = pending_mint(
        &app,
        pending.user_id,
        pending.tries,
        &pending.csrf,
        &pending.rd,
    )?;
    let jar = jar.add(auth_cookie(&app.cfg, TOTP_COOKIE, &fresh, TOTP_PENDING_TTL));
    let body = page(
        TotpTpl {
            csrf: &pending.csrf,
            error: "Invalid or already-used code.",
        },
        StatusCode::UNAUTHORIZED,
    )?;
    Ok((jar, body).into_response())
}

async fn finish_session(
    app: Arc<App>,
    jar: CookieJar,
    headers: HeaderMap,
    pending: PendingLogin,
    user_id: i64,
    username: String,
) -> Result<Response, AppError> {
    let now = crate::now();
    app.store.throttle_clear(&username)?;
    app.store.throttle_clear(&format!("totp:{username}"))?;
    app.store.purge_expired_sessions(now)?;
    app.store.purge_oauth(now)?;
    if app.cfg.audit_retention_days > 0 {
        app.store
            .prune_audit(now - (app.cfg.audit_retention_days * 86400) as i64)?;
    }
    let token = crypto::random_token()?;
    let token_hash = crypto::token_hash(&token).to_vec();
    let (ip, ua) = client_meta(&headers);
    app.store.create_session_full(
        user_id,
        &token_hash,
        now,
        app.cfg.session_ttl_secs as i64,
        "",
        &ip,
        &ua,
    )?;
    app.store.audit("login_success", &username, "", "mfa")?;
    let jar = jar.remove(unset_cookie(&app.cfg, TOTP_COOKIE));
    let (display_name, email) = app
        .store
        .find_user_by_id(user_id)?
        .map(|u| (u.display_name, u.email))
        .unwrap_or_default();
    let jar = add_session_cookies(&app, jar, &token, &username, &display_name, &email, now);
    let rd = safe_rd(&pending.rd, app.cfg.cookie_domain());
    let target = post_login_target(&app, user_id, &rd)?;
    Ok((jar, Redirect::to(target.as_str())).into_response())
}

#[derive(Deserialize)]
pub struct LogoutQuery {
    pub rd: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub id_token_hint: Option<String>,
    pub state: Option<String>,
}

async fn logout_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(q): Query<LogoutQuery>,
) -> Result<Response, AppError> {
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let mut rd = safe_rd(
        q.rd.or(q.post_logout_redirect_uri).as_deref().unwrap_or(""),
        app.cfg.cookie_domain(),
    );
    if let Some(st) = q
        .state
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 512)
        && rd != "/"
    {
        let sep = if rd.contains('?') { '&' } else { '?' };
        rd.push_str(&format!("{sep}state={}", percent_encode(st)));
    }
    // OIDC RP-Initiated Logout 1.0: when a valid `id_token_hint` signed by us matches
    // the current user, perform logout directly without an extra confirmation click.
    if let Some(hint) = q.id_token_hint.as_deref().filter(|s| !s.is_empty())
        && let Some(claims) = crate::issuer::jwt_verify_claims(&app.store, hint)
        && claims.get("sub").and_then(|v| v.as_str()) == Some(user.username.as_str())
    {
        app.store.delete_session(&token_hash)?;
        app.store.audit("logout", &user.username, "", "oidc_rp")?;
        crate::issuer::dispatch_backchannel_logout(&app, &user.username);
        let jar = jar
            .remove(unset_cookie(&app.cfg, app.cfg.cookie_name()))
            .remove(unset_cookie(&app.cfg, CF_AUTH_COOKIE));
        if rd != "/" {
            return Ok((jar, Redirect::to(rd.as_str())).into_response());
        }
        let body = page(SignedOutTpl, StatusCode::OK)?;
        return Ok((jar, body).into_response());
    }
    let csrf = app.store.session_csrf(&token_hash)?;
    page(
        LogoutTpl {
            username: &user.username,
            csrf: &csrf,
            rd: &rd,
        },
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct LogoutForm {
    pub csrf: Option<String>,
    pub rd: Option<String>,
}

async fn logout_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(form): Form<LogoutForm>,
) -> Result<Response, AppError> {
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    let ok = form
        .csrf
        .as_deref()
        .map(|c| bool::from(c.as_bytes().ct_eq(csrf.as_bytes())))
        .unwrap_or(false);
    if !ok {
        return Ok((StatusCode::BAD_REQUEST, "missing or invalid CSRF token").into_response());
    }
    app.store.delete_session(&token_hash)?;
    app.store.audit("logout", &user.username, "", "")?;
    crate::issuer::dispatch_backchannel_logout(&app, &user.username);
    let jar = jar
        .remove(unset_cookie(&app.cfg, app.cfg.cookie_name()))
        .remove(unset_cookie(&app.cfg, CF_AUTH_COOKIE));
    let rd = safe_rd(form.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    if rd != "/" {
        return Ok((jar, Redirect::to(rd.as_str())).into_response());
    }
    let body = page(SignedOutTpl, StatusCode::OK)?;
    Ok((jar, body).into_response())
}

/// Build a header value that cannot carry CR/LF or other control
/// characters; provider-supplied display names and e-mails are untrusted.
fn safe_header_value(value: &str) -> HeaderValue {
    let cleaned: Vec<u8> = value.bytes().filter(|b| *b >= 0x20 && *b != 0x7f).collect();
    HeaderValue::from_bytes(&cleaned).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Forward-auth endpoint, called by the reverse proxy (Caddy forward_auth)
/// with the original request's headers. 2xx grants access and carries the
/// identity headers; anything else is copied back to the client, so an
/// unauthenticated browser GET gets a redirect to the portal.
async fn verify(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let Some(fwd_host) = header_str(&headers, &HeaderName::from_static("x-forwarded-host")) else {
        // Only the trusted proxy should ever call this endpoint.
        return Ok((StatusCode::BAD_REQUEST, "missing X-Forwarded-Host").into_response());
    };
    let fwd_uri = header_str(&headers, &HeaderName::from_static("x-forwarded-uri"))
        .or_else(|| header_str(&headers, &HeaderName::from_static("x-original-uri")))
        .unwrap_or("/");
    let fwd_method = header_str(&headers, &HeaderName::from_static("x-forwarded-method"))
        .or_else(|| header_str(&headers, &HeaderName::from_static("x-original-method")))
        .unwrap_or("GET");
    let client_ip = crate::security::client_ip(&headers, &app.cfg.security);
    let client_country = crate::security::client_country(&headers, &app.cfg.security);
    let client_mtls_cn = crate::security::client_mtls_cn(&headers, &app.cfg.security);

    // Per-app policy (supports exact & wildcard host + optional path prefixes).
    let policy = app.cfg.policy_for_request(fwd_host, fwd_uri);
    if let Some(policy) = policy {
        if policy.action.eq_ignore_ascii_case("bypass") {
            let mut resp = StatusCode::OK.into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return Ok(resp);
        }
        if policy.cors_preflight_bypass == Some(true) && fwd_method.eq_ignore_ascii_case("OPTIONS")
        {
            let mut resp = StatusCode::OK.into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return Ok(resp);
        }
        if policy.action.eq_ignore_ascii_case("block") {
            tracing::info!(host = fwd_host, uri = fwd_uri, "verify blocked by policy");
            return Ok(verify_denied("forbidden"));
        }
    }

    let now = crate::now();
    let aud = policy.map(|p| p.effective_aud()).unwrap_or_else(|| {
        crypto::hex(&crypto::token_hash(
            fwd_host.to_ascii_lowercase().as_bytes(),
        ))
    });

    // Cloudflare Access-style Service Token M2M authentication.
    let st_id = header_str(&headers, &HeaderName::from_static("cf-access-client-id"));
    let st_secret = header_str(
        &headers,
        &HeaderName::from_static("cf-access-client-secret"),
    );
    if let (Some(cid), Some(csecret)) = (st_id, st_secret) {
        let secret_hash = crypto::hex(&crypto::token_hash(csecret.as_bytes()));
        let Some(st) = app.store.verify_service_token(cid, &secret_hash, now)? else {
            tracing::info!(
                host = fwd_host,
                client_id = cid,
                "verify denied: invalid service token"
            );
            return Ok(unauthenticated(&app.cfg, &headers, fwd_host));
        };
        if let Some(policy) = policy {
            let ctx = crate::config::AccessContext {
                groups: &[],
                email: "",
                client_ip: &client_ip,
                country: &client_country,
                mtls_cn: client_mtls_cn.as_deref(),
                service_token_id: Some(&st.client_id),
            };
            if !policy.evaluate(&ctx) {
                tracing::info!(host = fwd_host, client_id = %st.client_id, "verify denied service token by policy");
                return Ok(verify_denied("forbidden"));
            }
        }
        let assertion = sign_access_assertion(
            &app,
            &aud,
            "",
            "",
            "",
            &[],
            Some(&st.client_id),
            policy.and_then(|p| p.session_duration_secs),
            now,
        )?;
        let body = serde_json::json!({
            "sub": "",
            "common_name": st.client_id,
            "type": "app",
            "aud": [aud],
        })
        .to_string();
        let mut resp =
            (StatusCode::OK, [("content-type", "application/json")], body).into_response();
        let h = resp.headers_mut();
        h.insert(
            HeaderName::from_static("remote-user"),
            safe_header_value(&st.client_id),
        );
        h.insert(
            HeaderName::from_static("cf-access-jwt-assertion"),
            safe_header_value(&assertion),
        );
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(resp);
    }

    let has_session_cookie = jar.get(app.cfg.cookie_name()).is_some();
    let user = if let Some((u, _token_hash)) = current_session(&app, &jar).await? {
        u
    } else if !has_session_cookie
        && let Some(cf_cookie) = jar.get(CF_AUTH_COOKIE).map(|c| c.value())
        && let Some(claims) = crate::issuer::jwt_verify_claims(&app.store, cf_cookie)
        && claims.get("type").and_then(|v| v.as_str()) == Some("app")
        && claims
            .get("aud")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                let base = app.cfg.base_url();
                let pol_aud = policy.map(|p| p.effective_aud());
                arr.iter().any(|a| {
                    a.as_str().is_some_and(|s| {
                        s == base || s == app.cfg.public_url || pol_aud.as_deref() == Some(s)
                    })
                })
            })
        && let Some(sub) = claims.get("sub").and_then(|v| v.as_str())
        && let Ok(Some(u)) = app.store.find_user(sub)
        && u.enabled
        && app
            .store
            .user_has_active_session(u.id, now)
            .unwrap_or(false)
    {
        let groups = app
            .store
            .list_groups_for_username(&u.username)
            .unwrap_or_default();
        let mfa_enabled = u.totp_enabled
            || !app
                .store
                .webauthn_credentials_json(u.id)
                .unwrap_or_default()
                .is_empty();
        crate::store::SessionUser {
            id: u.id,
            username: u.username,
            display_name: u.display_name,
            email: u.email,
            groups,
            mfa_enabled,
            impersonator: String::new(),
            ip: String::new(),
            user_agent: String::new(),
            created_at: claims.get("iat").and_then(|v| v.as_i64()).unwrap_or(now),
        }
    } else {
        return Ok(unauthenticated(&app.cfg, &headers, fwd_host));
    };
    if let Some(policy) = policy {
        if let Some(max_dur) = policy.session_duration_secs
            && now.saturating_sub(user.created_at) > max_dur as i64
        {
            tracing::info!(
                host = fwd_host,
                user = %user.username,
                "verify requires re-auth: app session_duration_secs exceeded"
            );
            return Ok(unauthenticated_with_reauth(
                &app.cfg, &headers, fwd_host, true,
            ));
        }
        let ctx = crate::config::AccessContext {
            groups: &user.groups,
            email: &user.email,
            client_ip: &client_ip,
            country: &client_country,
            mtls_cn: client_mtls_cn.as_deref(),
            service_token_id: None,
        };
        if !policy.evaluate(&ctx) {
            tracing::info!(host = fwd_host, user = %user.username, "verify denied by policy");
            return Ok(verify_denied("forbidden"));
        }
    }
    let require_mfa = policy
        .and_then(|p| p.require_mfa)
        .unwrap_or_else(|| app.cfg.mfa_required());
    if require_mfa && !user.mfa_enabled {
        tracing::info!(host = fwd_host, user = %user.username, "verify denied: MFA required");
        return Ok(verify_denied("mfa_required"));
    }
    let assertion = sign_access_assertion(
        &app,
        &aud,
        &user.username,
        &user.display_name,
        &user.email,
        &user.groups,
        None,
        policy.and_then(|p| p.session_duration_secs),
        now,
    )?;
    let groups = user.groups.join(",");
    // Identity travels in headers (Caddy-style proxies) and in a JSON body
    // (proxies whose subrequest client only exposes the body, e.g. HAProxy).
    let body = serde_json::json!({
        "sub": user.username,
        "name": user.display_name,
        "email": user.email,
        "groups": groups,
    })
    .to_string();
    let mut resp = (StatusCode::OK, [("content-type", "application/json")], body).into_response();
    let h = resp.headers_mut();
    h.insert(
        HeaderName::from_static("remote-user"),
        safe_header_value(&user.username),
    );
    h.insert(
        HeaderName::from_static("remote-name"),
        safe_header_value(&user.display_name),
    );
    h.insert(
        HeaderName::from_static("remote-email"),
        safe_header_value(&user.email),
    );
    h.insert(
        HeaderName::from_static("remote-groups"),
        safe_header_value(&groups),
    );
    h.insert(
        HeaderName::from_static("cf-access-jwt-assertion"),
        safe_header_value(&assertion),
    );
    if !user.email.is_empty() {
        h.insert(
            HeaderName::from_static("cf-access-authenticated-user-email"),
            safe_header_value(&user.email),
        );
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// Add both the primary session cookie and the Cloudflare Access-compatible
/// `CF_Authorization` JWT cookie consistently across all login methods.
pub(crate) fn add_session_cookies(
    app: &App,
    jar: CookieJar,
    token: &[u8],
    username: &str,
    display_name: &str,
    email: &str,
    now: i64,
) -> CookieJar {
    let jar = jar.add(auth_cookie(
        &app.cfg,
        app.cfg.cookie_name(),
        &crypto::hex(token),
        app.cfg.session_ttl(),
    ));
    let groups = app
        .store
        .list_groups_for_username(username)
        .unwrap_or_default();
    if let Ok(cf_jwt) = sign_access_assertion(
        app,
        app.cfg.base_url(),
        username,
        display_name,
        email,
        &groups,
        None,
        None,
        now,
    ) {
        jar.add(auth_cookie(
            &app.cfg,
            CF_AUTH_COOKIE,
            &cf_jwt,
            app.cfg.session_ttl(),
        ))
    } else {
        jar
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_access_assertion(
    app: &App,
    aud: &str,
    sub: &str,
    name: &str,
    email: &str,
    groups: &[String],
    common_name: Option<&str>,
    duration_secs: Option<u64>,
    now: i64,
) -> Result<String, AppError> {
    let key = crate::issuer::ensure_jwt_key(&app.store)?;
    let ttl = duration_secs
        .map(|d| d as i64)
        .unwrap_or_else(|| app.cfg.session_ttl_secs as i64)
        .clamp(60, 86400);
    let mut claims = serde_json::json!({
        "iss": app.cfg.base_url(),
        "aud": [aud],
        "sub": sub,
        "type": "app",
        "iat": now,
        "exp": now + ttl,
    });
    if !email.is_empty() {
        claims["email"] = serde_json::json!(email);
    }
    if !name.is_empty() {
        claims["name"] = serde_json::json!(name);
    }
    if !groups.is_empty() {
        claims["groups"] = serde_json::json!(groups);
    }
    if let Some(cn) = common_name {
        claims["common_name"] = serde_json::json!(cn);
    }
    crypto::jwt_sign(&key.seed, &claims)
        .ok_or_else(|| AppError::from(anyhow::anyhow!("sign access assertion")))
}

#[derive(Deserialize)]
struct AccessLogoutQuery {
    #[serde(rename = "returnTo")]
    return_to: Option<String>,
}

/// Cloudflare Access-compatible logout endpoint (`/cdn-cgi/access/logout`).
async fn access_logout_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(q): Query<AccessLogoutQuery>,
) -> Result<Response, AppError> {
    if let Some((user, token_hash)) = current_session(&app, &jar).await? {
        app.store.delete_session(&token_hash)?;
        app.store.audit("logout", &user.username, "", "access")?;
        crate::issuer::dispatch_backchannel_logout(&app, &user.username);
    }
    let jar = jar
        .remove(unset_cookie(&app.cfg, app.cfg.cookie_name()))
        .remove(unset_cookie(&app.cfg, CF_AUTH_COOKIE));
    let rd = q
        .return_to
        .as_deref()
        .map(|s| safe_rd(s, app.cfg.cookie_domain()))
        .unwrap_or_else(|| "/login".to_string());
    Ok((jar, Redirect::to(&rd)).into_response())
}

/// Cloudflare Access-compatible identity endpoint (`/cdn-cgi/access/get-identity`).
async fn access_get_identity(
    State(app): State<Arc<App>>,
    jar: CookieJar,
) -> Result<Response, AppError> {
    let Some((user, _)) = current_session(&app, &jar).await? else {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            serde_json::json!({ "error": "unauthenticated" }).to_string(),
        )
            .into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(resp);
    };
    let body = serde_json::json!({
        "id": user.username,
        "email": user.email,
        "name": user.display_name,
        "groups": user.groups,
        "mfa_enabled": user.mfa_enabled,
        "iat": user.created_at,
    })
    .to_string();
    let mut resp = (StatusCode::OK, [("content-type", "application/json")], body).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// Caddy copies this response back to the client: browsers get a redirect to
/// the portal, API clients get a bare 401.
fn verify_denied(error: &str) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        serde_json::json!({ "error": error }).to_string(),
    )
        .into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Caddy copies this response back to the client: browsers get a redirect to
fn unauthenticated(cfg: &Config, headers: &HeaderMap, fwd_host: &str) -> Response {
    unauthenticated_with_reauth(cfg, headers, fwd_host, false)
}

fn unauthenticated_with_reauth(
    cfg: &Config,
    headers: &HeaderMap,
    fwd_host: &str,
    reauth: bool,
) -> Response {
    let method = header_str(headers, &HeaderName::from_static("x-forwarded-method"))
        .or_else(|| header_str(headers, &HeaderName::from_static("x-original-method")))
        .unwrap_or_default();
    let browser_get = method.is_empty()
        || method.eq_ignore_ascii_case("get")
        || method.eq_ignore_ascii_case("head");
    let xhr = header_str(headers, &HeaderName::from_static("x-requested-with"))
        .map(|v| v.eq_ignore_ascii_case("xmlhttprequest"))
        .unwrap_or(false);
    let wants_html = header_str(headers, &header::ACCEPT)
        .map(|v| v.contains("text/html"))
        .unwrap_or(false);

    if browser_get && wants_html && !xhr {
        let proto =
            header_str(headers, &HeaderName::from_static("x-forwarded-proto")).unwrap_or("https");
        let uri = header_str(headers, &HeaderName::from_static("x-forwarded-uri"))
            .or_else(|| header_str(headers, &HeaderName::from_static("x-original-uri")))
            .unwrap_or("/");
        let same_host = authority_of(&cfg.public_url)
            .as_deref()
            .and_then(authority_host)
            .zip(authority_host(&fwd_host.to_ascii_lowercase()))
            .is_some_and(|(a, b)| a == b);
        let rd = if same_host {
            uri.to_string()
        } else {
            format!("{proto}://{fwd_host}{uri}")
        };
        let login = if reauth {
            format!(
                "{}/login?reauth=1&rd={}",
                cfg.base_url(),
                percent_encode(&rd)
            )
        } else {
            format!("{}/login?rd={}", cfg.base_url(), percent_encode(&rd))
        };
        return Redirect::to(login.as_str()).into_response();
    }
    let mut resp = (StatusCode::UNAUTHORIZED, "{\"error\":\"unauthenticated\"}").into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn healthz(State(app): State<Arc<App>>) -> Result<Response, AppError> {
    app.store.ping()?;
    app.cache.ping().map_err(AppError::from)?;
    Ok((StatusCode::OK, "ok").into_response())
}

async fn livez() -> Response {
    (StatusCode::OK, "ok").into_response()
}

async fn metrics(State(app): State<Arc<App>>) -> Result<Response, AppError> {
    let now = crate::now();
    let users = app.store.list_users()?;
    let enabled = users.iter().filter(|u| u.enabled).count();
    let active = app.store.count_active_sessions(now)?;
    let body = format!(
        "# HELP authmonkey_up Process uptime in seconds.\n# TYPE authmonkey_up gauge\nauthmonkey_up 1\n\
# HELP authmonkey_uptime_seconds Process uptime in seconds.\n# TYPE authmonkey_uptime_seconds gauge\nauthmonkey_uptime_seconds {}\n\
# HELP authmonkey_requests_total HTTP requests handled.\n# TYPE authmonkey_requests_total counter\nauthmonkey_requests_total {}\n\
# HELP authmonkey_users_total Users.\n# TYPE authmonkey_users_total gauge\nauthmonkey_users_total {}\n\
# HELP authmonkey_users_enabled Enabled users.\n# TYPE authmonkey_users_enabled gauge\nauthmonkey_users_enabled {}\n\
# HELP authmonkey_sessions_active Active sessions.\n# TYPE authmonkey_sessions_active gauge\nauthmonkey_sessions_active {}\n",
        (now - app.started_at).max(0),
        app.requests.load(Ordering::Relaxed),
        users.len(),
        enabled,
        active
    );
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn style_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        include_str!("../templates/style.css"),
    )
        .into_response()
}

async fn passkey_login_js() -> Response {
    static_js(include_str!("../templates/passkey_login.js"))
}

async fn passkeys_js() -> Response {
    static_js(include_str!("../templates/passkeys.js"))
}

async fn admin_js() -> Response {
    static_js(include_str!("../templates/admin.js"))
}

fn static_js(src: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        src,
    )
        .into_response()
}
