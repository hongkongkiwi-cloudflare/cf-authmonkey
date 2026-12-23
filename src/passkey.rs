//! WebAuthn/passkey sign-in and credential management (schema v6).
//!
//! Passkey ceremonies are three-way: the browser gets a JSON challenge, the
//! pending ceremony state is held in memory (a restart cancels it), and the
//! finished credential is persisted as serialized JSON in webauthn_credentials.

use std::collections::HashMap;

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Form, Json};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use crate::web::{App, AppError, message_page, safe_rd};
use crate::{crypto, selfservice};

/// Ceremony states live only for this long; entries are pruned on access.
const WA_STATE_TTL: i64 = 120;
const MAX_WA_STATES: usize = 512;

pub enum WaState {
    Register(PasskeyRegistration, i64, Vec<u8>), // state, created, session token hash
    Authenticate(DiscoverableAuthentication, i64),
}

/// Build the relying party from config; None when passkeys are disabled
/// (they need cookie_domain as the RP id).
pub fn build_webauthn(cfg: &crate::config::Config) -> anyhow::Result<Option<Webauthn>> {
    if !cfg.passkeys_enabled() {
        return Ok(None);
    }
    let rp_id = cfg.cookie_domain().unwrap_or_default();
    let origin = match Url::parse(cfg.base_url()) {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %format!("{e}"), "passkeys disabled: public_url is not a valid URL");
            return Ok(None);
        }
    };
    match WebauthnBuilder::new(rp_id, &origin) {
        Ok(b) => match b.build() {
            Ok(wa) => Ok(Some(wa)),
            Err(e) => {
                tracing::warn!(error = %format!("{e}"), "passkeys disabled: bad WebAuthn config");
                Ok(None)
            }
        },
        Err(e) => {
            tracing::warn!(error = %format!("{e}"), "passkeys disabled: rp_id must be a domain of public_url");
            Ok(None)
        }
    }
}

fn prune(states: &mut HashMap<String, WaState>) {
    let now = crate::now();
    states.retain(|_, s| match s {
        WaState::Register(_, t, _) | WaState::Authenticate(_, t) => now - *t < WA_STATE_TTL,
    });
}

fn take_state(app: &App, key: &str) -> Option<WaState> {
    let mut guard = app.wa_states.lock().expect("wa states");
    prune(&mut guard);
    guard.remove(key)
}

fn put_state(app: &App, key: String, state: WaState) {
    let mut guard = app.wa_states.lock().expect("wa states");
    prune(&mut guard);
    if guard.len() >= MAX_WA_STATES
        && let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, s)| match s {
                WaState::Register(_, t, _) | WaState::Authenticate(_, t) => *t,
            })
            .map(|(k, _)| k.clone())
    {
        guard.remove(&oldest_key);
    }
    guard.insert(key, state);
}

// ---- account credential management ----

/// GET /account/passkeys — list credentials + inline registration JS.
pub async fn passkeys_page(
    State(app): State<Arc<App>>,
    jar: CookieJar,
) -> Result<Response, AppError> {
    let (user, token_hash) = match selfservice::require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let creds = app.store.list_webauthn_credentials(user.id)?;
    let csrf = app.store.session_csrf(&token_hash)?;
    crate::web::page(
        crate::templates::PasskeysTpl {
            username: &user.username,
            creds: &creds,
            csrf: &csrf,
        },
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct CsrfForm {
    pub csrf: Option<String>,
}

fn forbidden(msg: &str) -> Response {
    (StatusCode::FORBIDDEN, msg.to_string()).into_response()
}

/// POST /account/passkeys/start (form: csrf) — JSON creation options.
pub async fn register_start(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    let Some(wa) = app.wa.as_ref() else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Passkeys",
            "Passkey sign-in is not enabled on this instance.".into(),
        ));
    };
    let (user, token_hash) = match selfservice::require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !selfservice::check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(forbidden("bad csrf token"));
    }
    let user_uuid = Uuid::from_u128(user.id as u128);
    let (ccr, state) = wa
        .start_passkey_registration(user_uuid, &user.username, &user.display_name, None)
        .map_err(|e| AppError::from(anyhow::anyhow!("passkey registration start failed: {e}")))?;
    let key = crypto::hex(&crypto::random_token()?);
    put_state(
        &app,
        key.clone(),
        WaState::Register(state, crate::now(), token_hash),
    );
    Ok(json_state(&key, &ccr))
}

fn json_state(key: &str, challenge: &impl serde::Serialize) -> Response {
    let body = json!({ "state": key, "publicKey": challenge });
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

#[derive(Deserialize)]
pub struct FinishForm {
    pub state: Option<String>,
    /// The browser's `PublicKeyCredential` JSON, nested under `credential`.
    pub credential: Option<serde_json::Value>,
}

/// POST /account/passkeys/finish (JSON) — verify and persist the credential.
pub async fn register_finish(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Json(f): Json<FinishForm>,
) -> Result<Response, AppError> {
    let Some(wa) = app.wa.as_ref() else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let (user, _) = match selfservice::require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(key) = f.state.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    let Some(WaState::Register(state, _, reg_session)) = take_state(&app, key) else {
        return Ok(message_page(
            StatusCode::GONE,
            "Passkeys",
            "Registration attempt expired; start again.".into(),
        ));
    };
    // The ceremony is bound to the session that started it.
    let cur = crate::web::current_session(&app, &jar).await?;
    if cur.as_ref().map(|(_, h)| h.as_slice()) != Some(reg_session.as_slice()) {
        return Ok(forbidden("registration started from another session"));
    }
    let credential: RegisterPublicKeyCredential = match f.credential {
        Some(v) => match serde_json::from_value(v) {
            Ok(c) => c,
            Err(_) => return Ok(StatusCode::BAD_REQUEST.into_response()),
        },
        None => return Ok(StatusCode::BAD_REQUEST.into_response()),
    };
    let passkey: Passkey = wa
        .finish_passkey_registration(&credential, &state)
        .map_err(|e| AppError::from(anyhow::anyhow!("passkey registration finish failed: {e}")))?;
    let id_b64 = cred_id_b64(passkey.cred_id().as_ref());
    let passkey_json = serde_json::to_string(&passkey)
        .map_err(|e| AppError::from(anyhow::anyhow!("serialize passkey: {e}")))?;
    app.store
        .add_webauthn_credential(&id_b64, user.id, &passkey_json, "passkey")?;
    app.store.remove_required_action(user.id, "enroll_mfa")?;
    app.store
        .audit("passkey_registered", &user.username, "", &id_b64)?;
    Ok(Json(json!({ "ok": true })).into_response())
}

fn cred_id_b64(id: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id)
}

#[derive(Deserialize)]
pub struct DeleteForm {
    pub id: Option<String>,
    pub csrf: Option<String>,
}

/// POST /account/passkeys/delete (form) — remove one credential.
pub async fn passkey_delete(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<DeleteForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match selfservice::require_session(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !selfservice::check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(forbidden("bad csrf token"));
    }
    let Some(id) = f.id.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    let removed = app.store.delete_webauthn_credential(id, user.id)?;
    if removed {
        app.store.audit("passkey_removed", &user.username, "", id)?;
    }
    Ok(axum::response::Redirect::to("/account/passkeys").into_response())
}

// ---- passkey login ----

/// GET /login/passkey — page whose JS runs the ceremony, then follows the
/// redirect it is given.
pub async fn passkey_login_page(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    axum::extract::Query(q): axum::extract::Query<crate::web::RdQuery>,
) -> Result<Response, AppError> {
    if app.wa.is_none() {
        return Ok(Redirect::to("/login").into_response());
    }
    if crate::web::current_session(&app, &jar).await?.is_some() {
        return Ok(Redirect::to(&safe_rd(
            q.rd.as_deref().unwrap_or(""),
            app.cfg.cookie_domain(),
        ))
        .into_response());
    }
    crate::web::page(
        crate::templates::PasskeyLoginTpl {
            rd: &safe_rd(q.rd.as_deref().unwrap_or(""), app.cfg.cookie_domain()),
        },
        StatusCode::OK,
    )
}

/// POST /login/passkey/start — JSON request options for discoverable
/// credentials (no username typed).
pub async fn login_start(
    State(app): State<Arc<App>>,
    headers: axum::http::HeaderMap,
) -> Result<Response, AppError> {
    let Some(wa) = app.wa.as_ref() else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let ip = crate::security::client_ip(&headers, &app.cfg.security);
    if !ip.is_empty() {
        let now = crate::now();
        let tkey = format!("passkey:{ip}");
        if app.store.throttle_check(&tkey, now)?.is_some() {
            return Ok(message_page(
                StatusCode::TOO_MANY_REQUESTS,
                "Passkeys",
                "Too many passkey sign-in attempts; try again later.".into(),
            ));
        }
        let _ = app.store.throttle_fail_limit(&tkey, now, 30, 60, 300);
    }
    let (rcr, state) = wa
        .start_discoverable_authentication()
        .map_err(|e| AppError::from(anyhow::anyhow!("passkey auth start failed: {e}")))?;
    let key = crypto::hex(&crypto::random_token()?);
    put_state(
        &app,
        key.clone(),
        WaState::Authenticate(state, crate::now()),
    );
    Ok(json_state(&key, &rcr))
}

/// POST /login/passkey/finish (JSON) — verify the assertion, sign the user in.
pub async fn login_finish(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    Json(f): Json<FinishForm>,
) -> Result<Response, AppError> {
    let Some(wa) = app.wa.as_ref() else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let Some(key) = f.state.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    let Some(WaState::Authenticate(state, _)) = take_state(&app, key) else {
        return Ok(message_page(
            StatusCode::GONE,
            "Passkeys",
            "Sign-in attempt expired; try again.".into(),
        ));
    };
    let credential: PublicKeyCredential = match f.credential {
        Some(v) => match serde_json::from_value(v) {
            Ok(c) => c,
            Err(_) => return Ok(StatusCode::BAD_REQUEST.into_response()),
        },
        None => return Ok(StatusCode::BAD_REQUEST.into_response()),
    };
    let (_user_uuid, raw_cred_id) = match wa.identify_discoverable_authentication(&credential) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %format!("{e}"), "passkey identification rejected");
            return Ok(message_page(
                StatusCode::UNAUTHORIZED,
                "Sign in",
                "That passkey was not accepted.".into(),
            ));
        }
    };
    let id_b64 = cred_id_b64(raw_cred_id);
    let Some(user_id) = app.store.webauthn_credential_owner(&id_b64)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "That passkey is not registered here.".into(),
        ));
    };
    let Some(stored) = app.store.webauthn_credential_json(&id_b64, user_id)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "That passkey is not registered here.".into(),
        ));
    };
    let mut passkey: Passkey = match serde_json::from_str(&stored) {
        Ok(pk) => pk,
        Err(e) => {
            tracing::error!(error = %format!("{e}"), "corrupt passkey json");
            return Ok(message_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign in",
                "Unable to verify passkey.".into(),
            ));
        }
    };
    let dk: DiscoverableKey = DiscoverableKey::from(passkey.clone());
    let result = match wa.finish_discoverable_authentication(&credential, state, &[dk]) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %format!("{e}"), "passkey assertion rejected");
            return Ok(message_page(
                StatusCode::UNAUTHORIZED,
                "Sign in",
                "That passkey was not accepted.".into(),
            ));
        }
    };
    let Some(user) = app.store.find_user_by_id(user_id)? else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Sign in",
            "Unknown user.".into(),
        ));
    };
    if !user.enabled {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Sign in",
            "This account is disabled.".into(),
        ));
    }
    // Persist counter / backup-state updates from the authenticator.
    if passkey.update_credential(&result) == Some(true)
        && let Ok(updated) = serde_json::to_string(&passkey)
    {
        let _ = app.store.update_webauthn_credential(&id_b64, &updated);
    }
    let now = crate::now();
    app.store.purge_expired_sessions(now)?;
    let token = crypto::random_token()?;
    let token_hash = crypto::token_hash(&token).to_vec();
    let (ip, ua) = crate::web::client_meta(&headers);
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
        .audit("login_passkey", &user.username, "", &id_b64)?;
    let jar = crate::web::add_session_cookies(
        &app,
        jar,
        &token,
        &user.username,
        &user.display_name,
        &user.email,
        now,
    );
    let target = crate::web::post_login_target(&app, user_id, "")?;
    let mut body = json!({ "ok": true, "user": user.username });
    if !target.is_empty() {
        body["redirect"] = json!(target);
    }
    Ok((jar, Json(body)).into_response())
}
