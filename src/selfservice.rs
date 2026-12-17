//! Self-service portal (profile, password, sessions, authorized apps,
//! linked identities) and magic-link sign-in.

use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::crypto;
use crate::smtp;
use crate::templates::{
    AccountTpl, AppView, LinkView, MagicTpl, OtpRequestTpl, OtpVerifyTpl, ResetPasswordTpl,
    ResetRequestTpl, SessView, TotpSetupTpl,
};
use crate::web::{
    App, AppError, auth_cookie, current_session, message_page, page, percent_encode, safe_rd,
};

const MAGIC_TTL_SECS: i64 = 900;
const MAGIC_PER_HOUR: i64 = 3;
const RESET_TTL_SECS: i64 = 900;
const RESET_PER_HOUR: i64 = 3;

/// Shared per-IP cap for unauthenticated mail-sending endpoints.
fn mail_ip_limit(app: &App, headers: &HeaderMap, bucket: &str, now: i64) -> Result<bool, AppError> {
    let Some(ip_key) = crate::web::ip_throttle_key(headers) else {
        return Ok(true);
    };
    let key = format!("{bucket}:{}", ip_key.trim_start_matches("ip:"));
    if let Some(wait) = app.store.throttle_check(&key, now)? {
        let _ = wait;
        return Ok(false);
    }
    let _ = app.store.throttle_fail_limit(&key, now, 10, 900, 900);
    Ok(true)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.trim().as_bytes().ct_eq(b.as_bytes()))
}

pub(crate) fn fmt_age(now: i64, then: i64) -> String {
    let d = (now - then).max(0);
    if d < 60 {
        format!("{d}s ago")
    } else if d < 3600 {
        format!("{}m ago", d / 60)
    } else if d < 86400 {
        format!("{}h ago", d / 3600)
    } else {
        format!("{}d ago", d / 86400)
    }
}

pub(crate) async fn session_user(
    app: &App,
    jar: &CookieJar,
) -> Result<Option<(crate::store::SessionUser, Vec<u8>)>, AppError> {
    current_session(app, jar).await
}

pub(crate) async fn require_session(
    app: &Arc<App>,
    jar: &CookieJar,
) -> Result<(crate::store::SessionUser, Vec<u8>), Response> {
    match session_user(app, jar).await {
        Ok(Some(v)) => Ok(v),
        Ok(None) => Err(Redirect::to("/login?rd=/account").into_response()),
        Err(e) => Err(e.into_response()),
    }
}

// ---- /account ----

pub async fn account(State(app): State<Arc<App>>, jar: CookieJar) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let now = crate::now();
    let current_prefix = crypto::hex(&token_hash)[..12].to_string();
    let csrf = app.store.session_csrf(&token_hash)?;
    let sessions: Vec<(String, String, bool)> = app
        .store
        .list_user_sessions(user.id)?
        .into_iter()
        .map(|(sid, _created, seen, _exp)| {
            let current = sid == current_prefix;
            (sid, format!("last used {}", fmt_age(now, seen)), current)
        })
        .collect();
    let consents = app.store.list_consents(user.id)?;
    let links = app.store.list_links(user.id)?;
    let sess_views: Vec<SessView> = sessions
        .iter()
        .map(|(sid, seen, current)| SessView {
            sid,
            seen,
            current: *current,
        })
        .collect();
    let app_views: Vec<AppView> = consents
        .iter()
        .map(|(client_id, name, scopes)| AppView {
            client_id,
            name,
            scopes,
        })
        .collect();
    let link_views: Vec<LinkView> = links
        .iter()
        .map(|(source, email)| LinkView { source, email })
        .collect();
    let is_admin = user.groups.iter().any(|g| g == "admins");
    page(
        AccountTpl {
            username: &user.username,
            display: &user.display_name,
            email: &user.email,
            groups: &user.groups,
            sessions: &sess_views,
            apps: &app_views,
            links: &link_views,
            csrf: &csrf,
            is_admin,
        },
        StatusCode::OK,
    )
}

pub(crate) async fn check_csrf(
    app: &App,
    token_hash: &[u8],
    form_csrf: Option<&str>,
) -> Result<bool, AppError> {
    let csrf = app.store.session_csrf(token_hash)?;
    Ok(form_csrf.map(|f| ct_eq_str(f, &csrf)).unwrap_or(false))
}

#[derive(Deserialize)]
pub struct PasswordForm {
    pub current: Option<String>,
    pub new: Option<String>,
    pub csrf: Option<String>,
}

pub async fn password_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<PasswordForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Password",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let Some(local) = app.store.find_user_by_id(user.id)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Password",
            "Account not found.".into(),
        ));
    };
    if local.password_hash.is_empty() {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Password",
            "This account signs in through a linked provider and has no local password. Ask an administrator to set one."
                .into(),
        ));
    }
    let current = f.current.unwrap_or_default();
    match crate::web::verify_bounded(&app, current, &local.password_hash).await {
        crate::web::Verify::Pass => {}
        crate::web::Verify::Busy => {
            return Ok(message_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "Password",
                "The server is busy right now. Wait a moment and try again.".into(),
            ));
        }
        crate::web::Verify::Fail => {
            app.store
                .audit("password_change_denied", &user.username, "", "")?;
            return Ok(message_page(
                StatusCode::FORBIDDEN,
                "Password",
                "Current password is incorrect.".into(),
            ));
        }
    }
    let new = f.new.unwrap_or_default();
    if new.len() < 8 || new.len() > 1024 {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Password",
            "New password must be 8-1024 characters.".into(),
        ));
    }
    let Some(hash) = crate::web::hash_bounded(&app, new).await else {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Password",
            "The server is busy right now. Wait a moment and try again.".into(),
        ));
    };
    app.store.set_password(&user.username, &hash)?;
    app.store.delete_other_sessions(user.id, &token_hash)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .audit("password_changed", &user.username, "", "")?;
    Ok(message_page(
        StatusCode::OK,
        "Password",
        "Password updated. Your other sessions and authorized apps were signed out.".into(),
    ))
}

#[derive(Deserialize)]
pub struct SidForm {
    pub sid: Option<String>,
    pub csrf: Option<String>,
}

pub async fn session_revoke_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<SidForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sessions",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    if let Some(sid) = f.sid.filter(|s| s.len() == 12) {
        app.store.delete_session_by_prefix(user.id, sid.trim())?;
        app.store.audit("session_revoked", &user.username, "", "")?;
    }
    Ok(Redirect::to("/account").into_response())
}

#[derive(Deserialize)]
pub struct CsrfForm {
    pub csrf: Option<String>,
}

pub async fn logout_everywhere_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sessions",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    app.store.delete_other_sessions(user.id, &token_hash)?;
    app.store
        .audit("sessions_revoked_all", &user.username, "", "")?;
    Ok(Redirect::to("/account").into_response())
}

#[derive(Deserialize)]
pub struct AppForm {
    pub client_id: Option<String>,
    pub csrf: Option<String>,
}

pub async fn app_revoke_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<AppForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Applications",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    if let Some(client_id) = f.client_id.filter(|s| !s.is_empty()) {
        app.store.revoke_consent(user.id, &client_id)?;
        app.store
            .audit("oauth_consent_revoked", &user.username, &client_id, "")?;
    }
    Ok(Redirect::to("/account").into_response())
}

#[derive(Deserialize)]
pub struct LinkForm {
    pub source: Option<String>,
    pub csrf: Option<String>,
}

pub async fn unlink_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<LinkForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Identities",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let Some(local) = app.store.find_user_by_id(user.id)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Identities",
            "Account not found.".into(),
        ));
    };
    let source = f.source.filter(|s| !s.is_empty());
    if local.password_hash.is_empty() {
        let links = app.store.list_links(user.id)?;
        let remaining_links = links
            .iter()
            .filter(|(s, _)| source.as_deref() != Some(s.as_str()))
            .count();
        let passkeys = app.store.list_webauthn_credentials(user.id)?;
        if remaining_links == 0 && passkeys.is_empty() {
            return Ok(message_page(
                StatusCode::FORBIDDEN,
                "Identities",
                "Set a local password first, or you could lock yourself out.".into(),
            ));
        }
    }
    if let Some(source) = source {
        app.store.unlink_identity(user.id, &source)?;
        app.store
            .audit("identity_unlinked", &user.username, "", &source)?;
    }
    Ok(Redirect::to("/account").into_response())
}

// ---- TOTP self-service ----

pub async fn totp_setup(State(app): State<Arc<App>>, jar: CookieJar) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    let secret = match app.store.totp_secret_any(&user.username)? {
        Some(s) => s,
        None => {
            let s = crypto::base32(&crypto::random_token()?[..20]);
            app.store.set_totp_secret(&user.username, &s)?;
            s
        }
    };
    let enabled = app
        .store
        .find_user_by_id(user.id)?
        .map(|u| u.totp_enabled)
        .unwrap_or(false);
    let uri = format!(
        "otpauth://totp/AuthMonkey:{}?secret={}&issuer=AuthMonkey",
        user.username, secret
    );
    let recovery_remaining = app.store.count_unused_recovery_codes(user.id)?;
    page(
        TotpSetupTpl {
            enabled,
            secret: &secret,
            uri: &uri,
            csrf: &csrf,
            recovery_codes: &[],
            recovery_remaining,
        },
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct TotpEnableForm {
    pub code: Option<String>,
    pub csrf: Option<String>,
}

pub async fn totp_enable(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<TotpEnableForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Two-factor",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let Some(secret) = app.store.totp_secret_any(&user.username)? else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Two-factor",
            "No pending enrollment; reload the page.".into(),
        ));
    };
    let now = crate::now();
    let Some(step) = crypto::totp_match(&secret, f.code.as_deref().unwrap_or(""), now) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Two-factor",
            "That code did not match. Check your app and its clock, then try again.".into(),
        ));
    };
    app.store.set_totp_enabled(&user.username, true)?;
    app.store.consume_totp_step(&user.username, step as i64)?;
    let mut codes = Vec::with_capacity(8);
    let mut hashes = Vec::with_capacity(8);
    for _ in 0..8 {
        let code =
            crypto::recovery_code().ok_or_else(|| AppError::from(anyhow::anyhow!("random")))?;
        let hash = crypto::recovery_code_hash(&code)
            .ok_or_else(|| AppError::from(anyhow::anyhow!("recovery hash")))?;
        hashes.push(hash);
        codes.push(code);
    }
    app.store.replace_recovery_codes(user.id, &hashes)?;
    app.store
        .audit("totp_enabled", &user.username, "", "recovery codes issued")?;
    let uri = format!(
        "otpauth://totp/AuthMonkey:{}?secret={}&issuer=AuthMonkey",
        user.username, secret
    );
    let body = page(
        TotpSetupTpl {
            enabled: true,
            secret: &secret,
            uri: &uri,
            csrf: f.csrf.as_deref().unwrap_or(""),
            recovery_codes: &codes,
            recovery_remaining: codes.len() as i64,
        },
        StatusCode::OK,
    )?;
    Ok(body)
}

pub async fn totp_disable(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Two-factor",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    app.store.set_totp_enabled(&user.username, false)?;
    app.store.audit("totp_disabled", &user.username, "", "")?;
    Ok(Redirect::to("/account/totp").into_response())
}

// ---- password reset by e-mail ----

#[derive(Deserialize)]
pub struct ResetRequestForm {
    pub email: Option<String>,
    pub csrf: Option<String>,
}

fn cookie_csrf_ok(jar: &CookieJar, form_csrf: Option<&str>) -> bool {
    let cookie_csrf = jar
        .get(crate::web::CSRF_COOKIE)
        .map(|c| c.value().to_owned());
    match (cookie_csrf.as_deref(), form_csrf) {
        (Some(a), Some(b)) => ct_eq_str(b, a),
        _ => false,
    }
}

pub async fn reset_get(State(app): State<Arc<App>>, jar: CookieJar) -> Result<Response, AppError> {
    if !app.cfg.password_reset_enabled() {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Reset password",
            "Password reset is not enabled on this server.".into(),
        ));
    }
    let csrf = crypto::hex(&crypto::random_token()?);
    let jar = jar.add(auth_cookie(
        &app.cfg,
        crate::web::CSRF_COOKIE,
        &csrf,
        crate::web::LOGIN_CSRF_TTL,
    ));
    let body = page(
        ResetRequestTpl {
            csrf: &csrf,
            error: "",
        },
        StatusCode::OK,
    )?;
    Ok((jar, body).into_response())
}

pub async fn reset_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<ResetRequestForm>,
) -> Result<Response, AppError> {
    if !cookie_csrf_ok(&jar, f.csrf.as_deref()) {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Reset password",
            "Missing or invalid CSRF token. Reload the page and try again.".into(),
        ));
    }
    if !app.cfg.password_reset_enabled() {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Reset password",
            "Password reset is not enabled on this server.".into(),
        ));
    }
    let now = crate::now();
    if !mail_ip_limit(&app, &headers, "reset-ip", now)? {
        return Ok(message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Reset password",
            "Too many reset requests from this address. Try again later.".into(),
        ));
    }
    let Some(smtp_cfg) = app.cfg.smtp.clone() else {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Reset password",
            "No mail relay is configured.".into(),
        ));
    };
    let email = f.email.unwrap_or_default().trim().to_lowercase();
    if email.is_empty() || email.len() > 254 || !email.contains('@') {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Reset password",
            "Enter a valid email address.".into(),
        ));
    }
    if let Some((user_id, true)) = app.store.user_by_email_any(&email)?
        && let Some(user) = app.store.find_user_by_id(user_id)?
        && !user.email.is_empty()
        && app.store.count_password_resets(user_id, now - 3600)? < RESET_PER_HOUR
    {
        let token = crypto::hex(&crypto::random_token()?);
        let hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
        app.store
            .put_password_reset(&hash, user_id, now, RESET_TTL_SECS)?;
        let link = format!("{}/reset/{}", app.cfg.base_url(), token);
        let body = format!(
            "Reset your AuthMonkey password:\n\n{link}\n\nThe link is valid for {} minutes and can be used once. Setting a new password signs out all existing sessions and apps. If you did not ask for this, ignore this email.\n",
            RESET_TTL_SECS / 60
        );
        if smtp_cfg.dev_echo.unwrap_or(false) {
            tracing::warn!(to = %user.email, "smtp.dev_echo is set: password reset link written to the audit log instead of emailed");
            app.store
                .audit("password_reset_sent", &user.email, "", &link)?;
        } else {
            let to = user.email.clone();
            let sent = tokio::task::spawn_blocking(move || {
                smtp::send(&smtp_cfg, &to, "Reset your AuthMonkey password", body)
            })
            .await
            .map_err(AppError::from)?;
            match sent {
                Ok(()) => {
                    let _ = app.store.audit("password_reset_sent", &user.email, "", "");
                }
                Err(e) => {
                    tracing::error!(to = %user.email, error = %format!("{e:#}"), "failed to send password reset email");
                    let _ = app
                        .store
                        .audit("password_reset_failed", &user.email, "", "smtp error");
                }
            }
        }
    }
    Ok(message_page(
        StatusCode::OK,
        "Check your inbox",
        format!("If {email} has an account, a one-time password reset link is on its way."),
    ))
}

pub async fn reset_form_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    if !app.cfg.password_reset_enabled() {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Reset password",
            "Password reset is not enabled on this server.".into(),
        ));
    }
    let hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
    if app
        .store
        .peek_password_reset(&hash, crate::now())?
        .is_none()
    {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Reset password",
            "This reset link is invalid or has expired. Request a new one.".into(),
        ));
    }
    let csrf = crypto::hex(&crypto::random_token()?);
    let jar = jar.add(auth_cookie(
        &app.cfg,
        crate::web::CSRF_COOKIE,
        &csrf,
        crate::web::LOGIN_CSRF_TTL,
    ));
    let body = page(
        ResetPasswordTpl {
            csrf: &csrf,
            token: &token,
            error: "",
        },
        StatusCode::OK,
    )?;
    Ok((jar, body).into_response())
}

#[derive(Deserialize)]
pub struct ResetPasswordForm {
    pub password: Option<String>,
    pub csrf: Option<String>,
}

pub async fn reset_form_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Path(token): Path<String>,
    Form(f): Form<ResetPasswordForm>,
) -> Result<Response, AppError> {
    if !cookie_csrf_ok(&jar, f.csrf.as_deref()) {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Reset password",
            "Missing or invalid CSRF token. Reload the page and try again.".into(),
        ));
    }
    if !app.cfg.password_reset_enabled() {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Reset password",
            "Password reset is not enabled on this server.".into(),
        ));
    }
    let hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
    let now = crate::now();
    let Some(user_id) = app.store.peek_password_reset(&hash, now)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Reset password",
            "This reset link is invalid or has expired. Request a new one.".into(),
        ));
    };
    let Some(user) = app.store.find_user_by_id(user_id)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Reset password",
            "Account no longer exists.".into(),
        ));
    };
    if !user.enabled {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Reset password",
            "This account is disabled.".into(),
        ));
    }
    let password = f.password.unwrap_or_default();
    if password.len() < 8 || password.len() > 1024 {
        let csrf = jar
            .get(crate::web::CSRF_COOKIE)
            .map(|c| c.value().to_owned())
            .unwrap_or_default();
        return page(
            ResetPasswordTpl {
                csrf: &csrf,
                token: &token,
                error: "New password must be 8-1024 characters.",
            },
            StatusCode::BAD_REQUEST,
        );
    }
    let Some(new_hash) = crate::web::hash_bounded(&app, password).await else {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Reset password",
            "The server is busy right now. Wait a moment and try again.".into(),
        ));
    };
    if app.store.consume_password_reset(&hash, now)?.is_none() {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Reset password",
            "This reset link has already been used or expired.".into(),
        ));
    }
    app.store.set_password(&user.username, &new_hash)?;
    app.store.delete_password_resets_for_user(user.id)?;
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    app.store.audit("password_reset", &user.username, "", "")?;
    let jar = jar.remove(crate::web::unset_cookie(&app.cfg, crate::web::CSRF_COOKIE));
    let body = message_page(
        StatusCode::OK,
        "Password updated",
        "Your password has been changed and all existing sessions and apps were signed out. You can sign in now.".into(),
    );
    Ok((jar, body).into_response())
}

// ---- magic links ----

#[derive(Deserialize)]
pub struct MagicForm {
    pub email: Option<String>,
    pub rd: Option<String>,
    pub csrf: Option<String>,
}

pub async fn magic_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(q): Query<crate::web::RdQuery>,
) -> Result<Response, AppError> {
    let rd = safe_rd(q.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    if !app.cfg.magic_enabled() {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in",
            "Sign-in links are not enabled on this server.".into(),
        ));
    }
    let csrf = crypto::hex(&crypto::random_token()?);
    let jar = jar.add(auth_cookie(
        &app.cfg,
        crate::web::CSRF_COOKIE,
        &csrf,
        crate::web::LOGIN_CSRF_TTL,
    ));
    let body = page(
        MagicTpl {
            csrf: &csrf,
            rd: &rd,
            rd_enc: &percent_encode(&rd),
        },
        StatusCode::OK,
    )?;
    Ok((jar, body).into_response())
}

pub async fn magic_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<MagicForm>,
) -> Result<Response, AppError> {
    let cookie_csrf = jar
        .get(crate::web::CSRF_COOKIE)
        .map(|c| c.value().to_owned());
    let ok = match (cookie_csrf.as_deref(), f.csrf.as_deref()) {
        (Some(a), Some(b)) => ct_eq_str(b, a),
        _ => false,
    };
    if !ok {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    if !app.cfg.magic_enabled() {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in",
            "Sign-in links are not enabled on this server.".into(),
        ));
    }
    let now = crate::now();
    if !mail_ip_limit(&app, &headers, "magic-ip", now)? {
        return Ok(message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign in",
            "Too many sign-in link requests from this address. Try again later.".into(),
        ));
    }
    let Some(smtp_cfg) = app.cfg.smtp.clone() else {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in",
            "No mail relay is configured.".into(),
        ));
    };
    let email = f.email.unwrap_or_default().trim().to_lowercase();
    if email.is_empty() || email.len() > 254 || !email.contains('@') {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Enter a valid email address.".into(),
        ));
    }
    let rd = safe_rd(f.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    if app.store.count_magic_links(&email, now - 3600)? >= MAGIC_PER_HOUR {
        return Ok(message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign in",
            "Too many sign-in links requested for this address. Try again later.".into(),
        ));
    }
    let token = crypto::hex(&crypto::random_token()?);
    app.store.put_magic_link(
        &crypto::hex(&crypto::token_hash(token.as_bytes())),
        &email,
        &rd,
        now,
        MAGIC_TTL_SECS,
    )?;
    let link = format!("{}/magic/{}", app.cfg.base_url(), token);
    let body = format!(
        "Sign in to AuthMonkey:\n\n{link}\n\nThe link is valid for {} minutes and can be used once. If you did not ask for it, ignore this email.\n",
        MAGIC_TTL_SECS / 60
    );
    if smtp_cfg.dev_echo.unwrap_or(false) {
        tracing::warn!(to = %email, "smtp.dev_echo is set: sign-in link written to the audit log instead of emailed");
        app.store.audit("magic_link_sent", &email, "", &link)?;
    } else {
        let to = email.clone();
        let sent = tokio::task::spawn_blocking(move || {
            smtp::send(&smtp_cfg, &to, "Your AuthMonkey sign-in link", body)
        })
        .await
        .map_err(AppError::from)?;
        if let Err(e) = sent {
            tracing::error!(to = %email, error = %format!("{e:#}"), "failed to send magic link");
            let _ = app
                .store
                .audit("magic_link_failed", &email, "", "smtp error");
            return Ok(message_page(
                StatusCode::BAD_GATEWAY,
                "Sign in",
                "The sign-in email could not be sent; try again later.".into(),
            ));
        }
        let _ = app.store.audit("magic_link_sent", &email, "", "");
    }
    Ok(message_page(
        StatusCode::OK,
        "Check your inbox",
        format!("If {email} has an account, a one-time sign-in link is on its way."),
    ))
}

pub async fn magic_redeem(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
    let Some((email, rd)) = app.store.take_magic_link(&hash, crate::now())? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "This sign-in link is invalid or has expired. Request a new one.".into(),
        ));
    };
    let Some(user_id) = app.store.user_id_by_email(&email)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "No account uses that email address.".into(),
        ));
    };
    let Some(user) = app.store.find_user_by_id(user_id)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "No account uses that email address.".into(),
        ));
    };
    let now = crate::now();
    app.store.purge_expired_sessions(now)?;
    let token = crypto::random_token()?;
    let token_hash = crypto::token_hash(&token).to_vec();
    app.store
        .create_session(user_id, &token_hash, now, app.cfg.session_ttl_secs as i64)?;
    app.store.audit("magic_login", &user.username, "", "")?;
    let jar = jar.add(auth_cookie(
        &app.cfg,
        app.cfg.cookie_name(),
        &crypto::hex(&token),
        app.cfg.session_ttl(),
    ));
    let rd = safe_rd(&rd, app.cfg.cookie_domain());
    Ok((jar, Redirect::to(rd.as_str()).into_response()).into_response())
}

// ---- email OTP sign-in (the lighter sibling of magic links) ----

const OTP_TTL_SECS: i64 = 600;
const OTP_MAX_ATTEMPTS: i64 = 5;
const OTP_PER_HOUR: i64 = 3;

#[derive(Deserialize)]
pub struct OtpRequestForm {
    pub email: Option<String>,
    pub rd: Option<String>,
    pub csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct OtpVerifyForm {
    pub token: Option<String>,
    pub code: Option<String>,
    pub rd: Option<String>,
    pub csrf: Option<String>,
}

/// GET /login/otp — ask for username/email.
pub async fn otp_page(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(q): Query<crate::web::RdQuery>,
) -> Result<Response, AppError> {
    if !app.cfg.email_otp_enabled() {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Sign in",
            "Email code sign-in is not enabled on this instance.".into(),
        ));
    }
    let rd = safe_rd(q.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    let csrf = crypto::hex(&crypto::random_token()?);
    let jar = jar.add(auth_cookie(
        &app.cfg,
        crate::web::CSRF_COOKIE,
        &csrf,
        crate::web::LOGIN_CSRF_TTL,
    ));
    let rd_enc = percent_encode(&rd);
    Ok((
        jar,
        page(
            OtpRequestTpl {
                csrf: &csrf,
                rd: &rd,
                rd_enc: &rd_enc,
                error: "",
            },
            StatusCode::OK,
        )?,
    )
        .into_response())
}

/// POST /login/otp — send the 6-digit code to the user's email address.
pub async fn otp_request(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<OtpRequestForm>,
) -> Result<Response, AppError> {
    let cookie_csrf = jar
        .get(crate::web::CSRF_COOKIE)
        .map(|c| c.value().to_owned());
    let ok = match (cookie_csrf.as_deref(), f.csrf.as_deref()) {
        (Some(a), Some(b)) => ct_eq_str(b, a),
        _ => false,
    };
    if !ok {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    if !app.cfg.email_otp_enabled() {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in",
            "Email code sign-in is not enabled on this server.".into(),
        ));
    }
    let identifier = f.email.unwrap_or_default().trim().to_lowercase();
    if identifier.is_empty() || identifier.len() > 254 {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Enter a valid username or email address.".into(),
        ));
    }
    let rd = safe_rd(f.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain());
    let now = crate::now();
    if !mail_ip_limit(&app, &headers, "otp-ip", now)? {
        return Ok(message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign in",
            "Too many code requests from this address. Try again later.".into(),
        ));
    }
    // Accept either the username or the account email.
    let user = if identifier.contains('@') {
        app.store
            .user_id_by_email(&identifier)?
            .and_then(|id| app.store.find_user_by_id(id).ok().flatten())
    } else {
        app.store.find_user(&identifier).ok().flatten()
    };
    // The same bucket (and response) applies to existing and unknown
    // identifiers, so this endpoint cannot enumerate accounts.
    let canonical = user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_else(|| identifier.clone());
    let otp_key = format!("otp:{canonical}");
    if let Some(wait) = app.store.throttle_check(&otp_key, now)? {
        return Ok(message_page(
            StatusCode::TOO_MANY_REQUESTS,
            "Sign in",
            format!("Too many sign-in codes requested. Try again in {wait} seconds."),
        ));
    }
    let _ = app
        .store
        .throttle_fail_limit(&otp_key, now, OTP_PER_HOUR, 900, 900);
    let token = crypto::hex(&crypto::random_token()?);
    let token_hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
    let csrf = cookie_csrf.unwrap_or_default();
    if let Some(user) = user.filter(|u| u.enabled && !u.email.is_empty()) {
        app.store.purge_email_otps(now)?;
        let rnd = crypto::random_token()?;
        let code = format!(
            "{:06}",
            (u32::from(rnd[0]) << 24
                | u32::from(rnd[1]) << 16
                | u32::from(rnd[2]) << 8
                | u32::from(rnd[3]))
                % 1_000_000
        );
        let code_hash = crypto::hex(&crypto::token_hash(code.as_bytes()));
        app.store
            .put_email_otp(&token_hash, user.id, &code_hash, &rd, OTP_TTL_SECS)?;
        let body = format!(
            "Your AuthMonkey sign-in code is {code}.\n\nIt is valid for {} minutes and can be used once. If you did not ask for it, ignore this email.\n",
            OTP_TTL_SECS / 60
        );
        let smtp_cfg = app.cfg.smtp.clone().expect("otp enabled implies smtp");
        if smtp_cfg.dev_echo.unwrap_or(false) {
            tracing::warn!(to = %user.email, "smtp.dev_echo is set: sign-in code written to the audit log instead of emailed");
            app.store.audit(
                "email_otp_sent",
                &user.email,
                "",
                &format!("{token} {code}"),
            )?;
        } else {
            let to = user.email.clone();
            let sent = tokio::task::spawn_blocking(move || {
                smtp::send(&smtp_cfg, &to, "Your AuthMonkey sign-in code", body)
            })
            .await
            .map_err(AppError::from)?;
            if let Err(e) = sent {
                tracing::error!(to = %user.email, error = %format!("{e:#}"), "failed to send OTP code");
                let _ = app
                    .store
                    .audit("email_otp_failed", &user.email, "", "smtp error");
            } else {
                let _ = app.store.audit("email_otp_sent", &user.email, "", "");
            }
        }
    }
    page(
        OtpVerifyTpl {
            token: &token,
            csrf: &csrf,
            rd: &rd,
            error: "",
        },
        StatusCode::OK,
    )
}

/// POST /login/otp/verify — check the code, sign the user in.
pub async fn otp_verify(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<OtpVerifyForm>,
) -> Result<Response, AppError> {
    let cookie_csrf = jar
        .get(crate::web::CSRF_COOKIE)
        .map(|c| c.value().to_owned());
    let ok = match (cookie_csrf.as_deref(), f.csrf.as_deref()) {
        (Some(a), Some(b)) => ct_eq_str(b, a),
        _ => false,
    };
    if !ok {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let Some(token) = f.token.as_deref().filter(|t| !t.is_empty()) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Sign in",
            "This sign-in attempt is invalid. Request a new code.".into(),
        ));
    };
    let token_hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
    let rd_given = f.rd.unwrap_or_default();
    let now = crate::now();
    let Some((user_id, code_hash, rd)) = app.store.peek_email_otp(&token_hash, now)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "This sign-in code has expired. Request a new one.".into(),
        ));
    };
    let code = f.code.unwrap_or_default();
    let matches = code.len() == 6
        && code.bytes().all(|b| b.is_ascii_digit())
        && ct_eq_str(
            &crypto::hex(&crypto::token_hash(code.as_bytes())),
            &code_hash,
        );
    if !matches {
        let attempts = app.store.bump_email_otp(&token_hash)?;
        if attempts >= OTP_MAX_ATTEMPTS {
            app.store.take_email_otp(&token_hash)?;
            return Ok(message_page(
                StatusCode::UNAUTHORIZED,
                "Sign in",
                "Too many wrong codes. Request a new one.".into(),
            ));
        }
        let csrf = cookie_csrf.unwrap_or_default();
        let rd = safe_rd(&rd_given, app.cfg.cookie_domain());
        return page(
            OtpVerifyTpl {
                token,
                csrf: &csrf,
                rd: &rd,
                error: "That code is not right; check the email and try again.",
            },
            StatusCode::UNAUTHORIZED,
        );
    }
    app.store.take_email_otp(&token_hash)?;
    let Some(user) = app.store.find_user_by_id(user_id)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "This account no longer exists.".into(),
        ));
    };
    if !user.enabled {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Sign in",
            "This account is disabled.".into(),
        ));
    }
    app.store.purge_expired_sessions(now)?;
    let session = crypto::random_token()?;
    let session_hash = crypto::token_hash(&session).to_vec();
    app.store
        .create_session(user_id, &session_hash, now, app.cfg.session_ttl_secs as i64)?;
    app.store.audit("login_otp", &user.username, "", "")?;
    let jar = jar.add(auth_cookie(
        &app.cfg,
        app.cfg.cookie_name(),
        &crypto::hex(&session),
        app.cfg.session_ttl(),
    ));
    let rd = if rd_given.is_empty() {
        rd
    } else {
        safe_rd(&rd_given, app.cfg.cookie_domain())
    };
    Ok((jar, Redirect::to(rd.as_str()).into_response()).into_response())
}
