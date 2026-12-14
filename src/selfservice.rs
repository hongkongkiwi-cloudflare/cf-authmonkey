//! Self-service portal (profile, password, sessions, authorized apps,
//! linked identities) and magic-link sign-in.

use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::crypto;
use crate::smtp;
use crate::templates::{AccountTpl, AppView, LinkView, MagicTpl, SessView};
use crate::web::{
    App, AppError, auth_cookie, current_session, message_page, page, percent_encode, safe_rd,
};

const MAGIC_TTL_SECS: i64 = 900;
const MAGIC_PER_HOUR: i64 = 3;

fn ct_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.trim().as_bytes().ct_eq(b.as_bytes()))
}

fn fmt_age(now: i64, then: i64) -> String {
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

async fn session_user(
    app: &App,
    jar: &CookieJar,
) -> Result<Option<(crate::store::SessionUser, Vec<u8>)>, AppError> {
    current_session(app, jar).await
}

async fn require_session(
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
        },
        StatusCode::OK,
    )
}

async fn check_csrf(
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
    if !matches!(
        crate::web::verify_bounded(&app, current, &local.password_hash).await,
        crate::web::Verify::Pass
    ) {
        app.store
            .audit("password_change_denied", &user.username, "", "")?;
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Password",
            "Current password is incorrect.".into(),
        ));
    }
    let new = f.new.unwrap_or_default();
    if new.len() < 8 || new.len() > 1024 {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Password",
            "New password must be 8-1024 characters.".into(),
        ));
    }
    let hash = tokio::task::spawn_blocking(move || crypto::hash_password(new.as_bytes()))
        .await
        .map_err(AppError::from)??;
    app.store.set_password(&user.username, &hash)?;
    app.store.delete_other_sessions(user.id, &token_hash)?;
    app.store
        .audit("password_changed", &user.username, "", "")?;
    Ok(message_page(
        StatusCode::OK,
        "Password",
        "Password updated. Your other sessions were signed out.".into(),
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
    if local.password_hash.is_empty() && user.groups.is_empty() {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Identities",
            "Set a local password first, or you could lock yourself out.".into(),
        ));
    }
    if let Some(source) = f.source.filter(|s| !s.is_empty()) {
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
    page(
        crate::templates::TotpSetupTpl {
            enabled,
            secret: &secret,
            uri: &uri,
            csrf: &csrf,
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
    if !crypto::totp_verify(&secret, f.code.as_deref().unwrap_or(""), crate::now()) {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Two-factor",
            "That code did not match. Check your app and its clock, then try again.".into(),
        ));
    }
    app.store.set_totp_enabled(&user.username, true)?;
    app.store.audit("totp_enabled", &user.username, "", "")?;
    Ok(Redirect::to("/account/totp").into_response())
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
    let now = crate::now();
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
