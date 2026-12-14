use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Form, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::crypto;
use crate::store::{SessionUser, Store, StoreError};
use crate::templates::{HomeTpl, LoginTpl, LogoutTpl, SignedOutTpl};

pub const CSRF_COOKIE: &str = "gk_csrf";
const LOGIN_CSRF_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_LOGIN_BODY: usize = 16 * 1024;
const MAX_PASSWORD_LEN: usize = 1024;
/// Cap concurrent Argon2 runs: each burns ~19 MiB, and the box this runs on
/// may have very little memory to spare.
const MAX_HASH_CONCURRENCY: usize = 4;
const CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

pub struct App {
    pub cfg: Config,
    pub store: Arc<Store>,
    /// PHC hash of a random throwaway password. It is verified against when
    /// the submitted username does not exist, so response timing does not
    /// reveal whether an account exists.
    pub dummy_hash: String,
    pub hash_permits: Arc<Semaphore>,
}

pub fn build_app(cfg: Config, store: Arc<Store>) -> anyhow::Result<App> {
    let dummy = crypto::random_token()?;
    Ok(App {
        dummy_hash: crypto::hash_password(&dummy)?,
        cfg,
        store,
        hash_permits: Arc::new(Semaphore::new(MAX_HASH_CONCURRENCY)),
    })
}

pub fn router(app: App) -> Router {
    let state = Arc::new(app);
    Router::new()
        .route("/", get(root))
        .route("/login", get(login_get).post(login_post))
        .route("/logout", get(logout_get).post(logout_post))
        .route("/api/verify", get(verify))
        .route("/healthz", get(healthz))
        .route("/style.css", get(style_css))
        .layer(DefaultBodyLimit::max(MAX_LOGIN_BODY))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP),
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
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn serve(cfg: Config) -> anyhow::Result<()> {
    let store = Arc::new(Store::open(&cfg.database)?);
    let app = build_app(cfg.clone(), store)?;
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    tracing::info!(
        listen = %cfg.listen,
        database = %cfg.database.display(),
        public_url = %cfg.public_url,
        "gatekeeper listening"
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

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        Self(e)
    }
}

// ---- shared helpers ----

async fn current_session(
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
    let user = app.store.session_user(&hash, crate::now())?;
    Ok(user.map(|u| (u, hash)))
}

fn page<T: askama::Template>(tpl: T, status: StatusCode) -> Result<Response, AppError> {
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
    header_str(headers, &HeaderName::from_static("x-forwarded-for"))
        .unwrap_or("direct")
        .to_owned()
}

fn auth_cookie(cfg: &Config, name: &str, value: &str, max_age: Duration) -> Cookie<'static> {
    let mut b = Cookie::build((name.to_owned(), value.to_owned()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(cookie::time::Duration::seconds(max_age.as_secs() as i64));
    if let Some(domain) = cfg.cookie_domain() {
        b = b.domain(domain.to_owned());
    }
    if cfg.secure() {
        b = b.secure(true);
    }
    b.build()
}

fn unset_cookie(cfg: &Config, name: &str) -> Cookie<'static> {
    let mut b = Cookie::build((name.to_owned(), ""))
        .path("/")
        .http_only(true)
        .max_age(cookie::time::Duration::seconds(0));
    if let Some(domain) = cfg.cookie_domain() {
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
    if rd.bytes().any(|b| b < 0x21 || b == 0x7f) {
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
    if authority.starts_with('[') {
        return "/".into(); // IPv6 literal never matches a DNS cookie domain
    }
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = authority
        .split_once(':')
        .map_or(authority, |(h, _)| h)
        .to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    if host == domain || host.ends_with(&format!(".{domain}")) {
        rd.to_string()
    } else {
        "/".into()
    }
}

fn percent_encode(s: &str) -> String {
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

#[derive(Deserialize)]
pub struct RdQuery {
    pub rd: Option<String>,
}

async fn login_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(q): Query<RdQuery>,
) -> Result<Response, AppError> {
    let rd = safe_rd(q.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    if current_session(&app, &jar).await?.is_some() {
        return Ok(Redirect::to(&rd).into_response());
    }
    let csrf = crypto::hex(&crypto::random_token()?);
    let jar = jar.add(auth_cookie(&app.cfg, CSRF_COOKIE, &csrf, LOGIN_CSRF_TTL));
    let body = page(
        LoginTpl {
            rd: &rd,
            csrf: &csrf,
            error: "",
            retry_secs: 0,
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
    let username = form.username.trim().to_lowercase();
    let now = crate::now();

    if let Some(wait) = app.store.throttle_check(&username, now)? {
        let body = page(
            LoginTpl {
                rd: &rd,
                csrf: form.csrf.as_deref().unwrap_or(""),
                error: "",
                retry_secs: wait.max(1) as u64,
            },
            StatusCode::TOO_MANY_REQUESTS,
        )?;
        return Ok(body);
    }

    let known = app.store.find_user(&username)?;
    let (hash, user_id, enabled) = match &known {
        Some(u) => (u.password_hash.clone(), Some(u.id), u.enabled),
        None => (app.dummy_hash.clone(), None, true),
    };
    if form.password.len() > MAX_PASSWORD_LEN {
        // Reject oversized input without spending an Argon2 run on it.
        return Ok(deny_login(&app, &headers, form, rd, username, false));
    }

    let password = std::mem::take(&mut form.password);
    match verify_bounded(&app, password, &hash).await {
        Verify::Pass if user_id.is_some() && enabled => {
            let id = user_id.expect("checked above");
            app.store.throttle_clear(&username)?;
            app.store.purge_expired_sessions(now)?;
            let token = crypto::random_token()?;
            let token_hash = crypto::token_hash(&token).to_vec();
            app.store
                .create_session(id, &token_hash, now, app.cfg.session_ttl_secs as i64)?;
            app.store
                .audit("login_success", &username, &remote_ip(&headers), "")?;
            let jar = jar.add(auth_cookie(
                &app.cfg,
                app.cfg.cookie_name(),
                &crypto::hex(&token),
                app.cfg.session_ttl(),
            ));
            Ok((jar, Redirect::to(&rd)).into_response())
        }
        outcome => {
            let disabled = matches!(outcome, Verify::Pass) && known.is_some() && !enabled;
            Ok(deny_login(&app, &headers, form, rd, username, disabled))
        }
    }
}

/// Throttle bump, audit entry, and the login form again with a generic error.
/// Store failures are logged, never surfaced: an error response here would
/// leak service health into a guessing oracle.
fn deny_login(
    app: &Arc<App>,
    headers: &HeaderMap,
    form: LoginForm,
    rd: String,
    username: String,
    disabled: bool,
) -> Response {
    let _ = app.store.throttle_fail(&username, crate::now());
    let detail = if disabled { "disabled" } else { "" };
    let _ = app
        .store
        .audit("login_failed", &username, &remote_ip(headers), detail);
    let csrf = form.csrf.clone().unwrap_or_default();
    match page(
        LoginTpl {
            rd: &rd,
            csrf: &csrf,
            error: "Invalid username or password.",
            retry_secs: 0,
        },
        StatusCode::UNAUTHORIZED,
    ) {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

pub enum Verify {
    Pass,
    Fail,
    Busy,
}

async fn verify_bounded(app: &App, password: String, phc: &str) -> Verify {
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

async fn logout_get(State(app): State<Arc<App>>, jar: CookieJar) -> Result<Response, AppError> {
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    page(
        LogoutTpl {
            username: &user.username,
            csrf: &csrf,
        },
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct LogoutForm {
    pub csrf: Option<String>,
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
    let jar = jar.remove(unset_cookie(&app.cfg, app.cfg.cookie_name()));
    let body = page(SignedOutTpl, StatusCode::OK)?;
    Ok((jar, body).into_response())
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
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        return Ok(unauthenticated(&app.cfg, &headers, fwd_host));
    };
    app.store.touch_session(&token_hash, crate::now())?;
    let groups = user.groups.join(",");
    let mut resp = (
        StatusCode::OK,
        [
            ("remote-user", user.username.as_str()),
            ("remote-name", user.display_name.as_str()),
            ("remote-email", user.email.as_str()),
            ("remote-groups", groups.as_str()),
        ],
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// Caddy copies this response back to the client: browsers get a redirect to
/// the portal, API clients get a bare 401.
fn unauthenticated(cfg: &Config, headers: &HeaderMap, fwd_host: &str) -> Response {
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
        let uri = header_str(headers, &HeaderName::from_static("x-forwarded-uri")).unwrap_or("/");
        let original = format!("{proto}://{fwd_host}{uri}");
        let login = format!("{}/login?rd={}", cfg.base_url(), percent_encode(&original));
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
    Ok((StatusCode::OK, "ok").into_response())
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
