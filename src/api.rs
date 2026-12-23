use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::crypto;
use crate::store::StoreError;
use crate::web::{App, AppError, hash_bounded, validate_password_async};

const ADMIN_SCOPES: &[&str] = &["admin", "read"];
const REQUIRED_ACTIONS: &[&str] = &[
    "change_password",
    "update_profile",
    "accept_terms",
    "enroll_mfa",
    "verify_email",
];

fn api_error(status: StatusCode, error: &str, message: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({"error": error, "error_description": message})),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn ok_json(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

fn require_api(
    app: &Arc<App>,
    headers: &HeaderMap,
    write: bool,
) -> Result<crate::store::ApiTokenRow, Response> {
    let Some(token) = bearer_token(headers) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Bearer API token required",
        ));
    };
    let hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
    let Some(row) = app.store.find_api_token(&hash, crate::now()).map_err(|e| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            &e.to_string(),
        )
    })?
    else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Invalid or expired API token",
        ));
    };
    let scopes: Vec<&str> = row
        .scopes
        .split([',', ' '])
        .filter(|s| !s.is_empty())
        .collect();
    let allowed = scopes.contains(&"admin") || (!write && scopes.contains(&"read"));
    if !allowed {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "API token scope does not allow this operation",
        ));
    }
    Ok(row)
}

fn validate_required_actions(actions: &[String]) -> Result<(), String> {
    for a in actions {
        if !REQUIRED_ACTIONS.contains(&a.as_str()) {
            return Err(format!("unknown required action: {a}"));
        }
    }
    Ok(())
}

fn validate_groups(groups: &[String]) -> Result<(), String> {
    for g in groups {
        if !crate::config::valid_group_name(g) {
            return Err(format!("invalid group name: {g}"));
        }
    }
    Ok(())
}

fn validate_email(email: &str) -> Result<(), String> {
    if !email.is_empty() && (email.len() > 254 || !email.contains('@')) {
        return Err("invalid email address".into());
    }
    Ok(())
}

fn user_json(app: &Arc<App>, username: &str) -> Result<Option<Value>, AppError> {
    let Some(u) = app.store.find_user(username)? else {
        return Ok(None);
    };
    let groups = app.store.list_groups_for_username(&u.username)?;
    let sessions: Vec<Value> = app
        .store
        .list_user_sessions_meta(u.id)?
        .into_iter()
        .map(|(sid, created, seen, expires, ip, ua, impersonator)| {
            json!({
                "id": sid,
                "created_at": created,
                "last_seen_at": seen,
                "expires_at": expires,
                "ip": ip,
                "user_agent": ua,
                "impersonator": impersonator,
            })
        })
        .collect();
    let apps: Vec<Value> = app
        .store
        .list_consents(u.id)?
        .into_iter()
        .map(|(client_id, name, scopes)| json!({"client_id": client_id, "name": name, "scopes": scopes}))
        .collect();
    let passkeys: Vec<Value> = app
        .store
        .list_webauthn_credentials(u.id)?
        .into_iter()
        .map(|(id, label)| json!({"id": id, "label": label}))
        .collect();
    let links: Vec<Value> = app
        .store
        .list_links(u.id)?
        .into_iter()
        .map(|(source, email)| json!({"source": source, "email": email}))
        .collect();
    let required_actions = app.store.list_required_actions(u.id)?;
    let recovery_remaining = app.store.count_unused_recovery_codes(u.id)?;
    Ok(Some(json!({
        "username": u.username,
        "display_name": u.display_name,
        "email": u.email,
        "email_verified": u.email_verified,
        "enabled": u.enabled,
        "totp_enabled": u.totp_enabled,
        "mfa_enabled": u.totp_enabled || !passkeys.is_empty(),
        "groups": groups,
        "required_actions": required_actions,
        "recovery_codes_remaining": recovery_remaining,
        "sessions": sessions,
        "apps": apps,
        "passkeys": passkeys,
        "links": links,
    })))
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    pub q: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list_users(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    let query = q.q.unwrap_or_default().trim().to_lowercase();
    let users: Vec<_> = app
        .store
        .list_users()?
        .into_iter()
        .filter(|u| {
            query.is_empty()
                || u.username.to_lowercase().contains(&query)
                || u.display_name.to_lowercase().contains(&query)
                || u.email.to_lowercase().contains(&query)
        })
        .take(q.limit.unwrap_or(500).clamp(1, 2000) as usize)
        .collect();
    Ok(ok_json(StatusCode::OK, json!({"users": users})))
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: Option<String>,
    pub display: Option<String>,
    pub email: Option<String>,
    pub groups: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub email_verified: Option<bool>,
    pub required_actions: Option<Vec<String>>,
}

pub async fn create_user(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<CreateUserRequest>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = body.username.trim().to_lowercase();
    if !crate::config::valid_username(&username) {
        return Ok(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "username must be 1-64 chars of a-z0-9._-",
        ));
    }
    let email = body.email.unwrap_or_default().trim().to_lowercase();
    if let Err(e) = validate_email(&email) {
        return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &e));
    }
    let groups = body.groups.unwrap_or_default();
    if let Err(e) = validate_groups(&groups) {
        return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &e));
    }
    let mut actions = body.required_actions.unwrap_or_default();
    if let Err(e) = validate_required_actions(&actions) {
        return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &e));
    }
    let mut temporary_password = None;
    let password = match body.password {
        Some(p) => p,
        None => {
            let p = format!("Tmp-{}-a1!", &crypto::hex(&crypto::random_token()?)[..12]);
            temporary_password = Some(p.clone());
            actions.push("change_password".into());
            p
        }
    };
    if let Err(msg) = validate_password_async(&app, None, password.clone()).await {
        return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &msg));
    }
    let Some(hash) = hash_bounded(&app, password).await else {
        return Ok(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "server is busy hashing passwords",
        ));
    };
    let id = match app.store.create_user(
        &username,
        &hash,
        body.display.as_deref().unwrap_or("").trim(),
        &email,
    ) {
        Ok(id) => id,
        Err(StoreError::UsernameTaken) => {
            return Ok(api_error(
                StatusCode::CONFLICT,
                "conflict",
                "username already exists",
            ));
        }
        Err(StoreError::EmailTaken) => {
            return Ok(api_error(
                StatusCode::CONFLICT,
                "conflict",
                "email address already exists",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    for g in &groups {
        app.store.add_group(&username, g)?;
    }
    if body.enabled == Some(false) {
        app.store.set_enabled(&username, false)?;
    }
    if body.email_verified == Some(true) {
        app.store.set_email_verified(&username, true)?;
    }
    app.store.set_required_actions(id, &actions)?;
    app.store.audit(
        "api_user_created",
        &token.created_by,
        "",
        &format!("{username} token={}", token.name),
    )?;
    let user = user_json(&app, &username)?.unwrap_or(Value::Null);
    let mut resp = json!({"user": user});
    if let Some(p) = temporary_password {
        resp["temporary_password"] = json!(p);
    }
    Ok(ok_json(StatusCode::CREATED, resp))
}

pub async fn get_user(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    let Some(user) = user_json(&app, &username.trim().to_lowercase())? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    };
    Ok(ok_json(StatusCode::OK, json!({"user": user})))
}

#[derive(Deserialize)]
pub struct UpdateUserRequest {
    pub display: Option<String>,
    pub email: Option<String>,
    pub enabled: Option<bool>,
    pub groups: Option<Vec<String>>,
    pub required_actions: Option<Vec<String>>,
    pub email_verified: Option<bool>,
}

pub async fn update_user(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = username.trim().to_lowercase();
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    };
    if let Some(display) = &body.display
        && display.chars().count() > 200
    {
        return Ok(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "display name too long",
        ));
    }
    if let Some(email) = &body.email {
        let email = email.trim().to_lowercase();
        if let Err(e) = validate_email(&email) {
            return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &e));
        }
    }
    let display = body
        .display
        .map(|d| d.trim().to_string())
        .unwrap_or_else(|| user.display_name.clone());
    let email = body
        .email
        .map(|e| e.trim().to_lowercase())
        .unwrap_or_else(|| user.email.clone());
    match app.store.set_user_profile(&username, &display, &email) {
        Ok(_) => {}
        Err(StoreError::EmailTaken) => {
            return Ok(api_error(
                StatusCode::CONFLICT,
                "conflict",
                "email address already exists",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    if let Some(enabled) = body.enabled {
        app.store.set_enabled(&username, enabled)?;
    }
    if let Some(groups) = body.groups {
        if let Err(e) = validate_groups(&groups) {
            return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &e));
        }
        for old in app.store.list_groups_for_username(&username)? {
            app.store.remove_group(&username, &old)?;
        }
        for g in &groups {
            app.store.add_group(&username, g)?;
        }
    }
    if let Some(actions) = body.required_actions {
        if let Err(e) = validate_required_actions(&actions) {
            return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &e));
        }
        app.store.set_required_actions(user.id, &actions)?;
    }
    if let Some(verified) = body.email_verified {
        app.store.set_email_verified(&username, verified)?;
    }
    app.store.audit(
        "api_user_updated",
        &token.created_by,
        "",
        &format!("{username} token={}", token.name),
    )?;
    let user = user_json(&app, &username)?.unwrap_or(Value::Null);
    Ok(ok_json(StatusCode::OK, json!({"user": user})))
}

pub async fn delete_user(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = username.trim().to_lowercase();
    if username == token.created_by {
        return Ok(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "cannot delete the account that owns this token",
        ));
    }
    if !app.store.delete_user(&username)? {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    }
    app.store.audit(
        "api_user_deleted",
        &token.created_by,
        "",
        &format!("{username} token={}", token.name),
    )?;
    Ok(ok_json(StatusCode::OK, json!({"deleted": username})))
}

#[derive(Deserialize)]
pub struct PasswordRequest {
    pub password: String,
}

pub async fn user_password(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(body): Json<PasswordRequest>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = username.trim().to_lowercase();
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    };
    if let Err(msg) = validate_password_async(&app, Some(user.id), body.password.clone()).await {
        return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &msg));
    }
    let Some(hash) = hash_bounded(&app, body.password).await else {
        return Ok(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "server is busy hashing passwords",
        ));
    };
    app.store
        .set_password_with_history(&user.username, &hash, app.cfg.password_history_limit())?;
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    app.store
        .remove_required_action(user.id, "change_password")?;
    app.store.audit(
        "api_password_reset",
        &token.created_by,
        "",
        &format!("{username} token={}", token.name),
    )?;
    Ok(ok_json(StatusCode::OK, json!({"result": "ok"})))
}

pub async fn user_mfa_reset(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = username.trim().to_lowercase();
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    };
    app.store.set_totp_enabled(&user.username, false)?;
    app.store.delete_all_webauthn_credentials(user.id)?;
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    app.store.audit(
        "api_mfa_reset",
        &token.created_by,
        "",
        &format!("{username} token={}", token.name),
    )?;
    Ok(ok_json(StatusCode::OK, json!({"result": "ok"})))
}

pub async fn user_unlock(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = username.trim().to_lowercase();
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    };
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    app.store
        .audit("api_user_unlocked", &token.created_by, "", &username)?;
    Ok(ok_json(StatusCode::OK, json!({"result": "ok"})))
}

pub async fn user_revoke_sessions(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = username.trim().to_lowercase();
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    };
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .audit("api_sessions_revoked", &token.created_by, "", &username)?;
    Ok(ok_json(StatusCode::OK, json!({"result": "ok"})))
}

pub async fn user_impersonate(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let username = username.trim().to_lowercase();
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such user",
        ));
    };
    if !user.enabled {
        return Ok(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "cannot impersonate a disabled account",
        ));
    }
    let raw = crypto::random_token()?;
    let hash = crypto::token_hash(&raw).to_vec();
    let now = crate::now();
    app.store.create_session_full(
        user.id,
        &hash,
        now,
        app.cfg.session_ttl_secs as i64,
        &format!("api:{}", token.created_by),
        "",
        "",
    )?;
    app.store.audit(
        "api_impersonation",
        &token.created_by,
        "",
        &format!("session_for={username}"),
    )?;
    Ok(ok_json(
        StatusCode::OK,
        json!({"session_token": crypto::hex(&raw), "username": username}),
    ))
}

pub async fn audit(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let rows: Vec<Value> = app
        .store
        .list_audit(limit)?
        .into_iter()
        .map(|(id, ts, event, username, remote, detail)| {
            json!({
                "id": id,
                "ts": ts,
                "event": event,
                "username": username,
                "remote": remote,
                "detail": detail,
            })
        })
        .collect();
    Ok(ok_json(StatusCode::OK, json!({"events": rows})))
}

pub async fn list_clients(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    let clients: Vec<Value> = app
        .store
        .list_clients()?
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id,
                "name": c.name,
                "source": c.source,
                "redirect_uris": c.redirect_uris,
                "scopes": c.scopes,
                "allow_introspect": c.allow_introspect,
                "allow_client_credentials": c.allow_client_credentials,
            })
        })
        .collect();
    Ok(ok_json(StatusCode::OK, json!({"clients": clients})))
}

pub async fn delete_client(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let existed = app.store.delete_client(&id)?;
    let _ = app.store.revoke_all_client_tokens(&id);
    if existed {
        app.store
            .audit("api_client_deleted", &token.created_by, "", &id)?;
    }
    Ok(ok_json(
        StatusCode::OK,
        json!({"deleted": id, "existed": existed}),
    ))
}

pub async fn rotate_client_secret(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let Some(client) = app.store.find_client(&id)? else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such client",
        ));
    };
    if client.source == "config" {
        return Ok(api_error(
            StatusCode::CONFLICT,
            "conflict",
            "config-managed clients get their secret from secret_env",
        ));
    }
    let secret = crypto::hex(&crypto::random_token()?);
    let hash = crypto::hex(&crypto::token_hash(secret.as_bytes()));
    app.store.set_client_secret(&id, &hash)?;
    app.store
        .audit("api_client_secret_rotated", &token.created_by, "", &id)?;
    Ok(ok_json(
        StatusCode::OK,
        json!({"client_id": id, "client_secret": secret}),
    ))
}

#[derive(Deserialize)]
pub struct WebhookCreateRequest {
    pub name: String,
    pub url: String,
    pub events: Option<String>,
    pub secret: Option<String>,
    pub enabled: Option<bool>,
}

fn validate_webhook_url(url: &str) -> Result<(), String> {
    crate::webhooks::is_safe_webhook_url(url)
}

pub async fn list_webhooks(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    let hooks: Vec<Value> = app
        .store
        .list_webhooks()?
        .into_iter()
        .map(|w| {
            json!({
                "id": w.id,
                "name": w.name,
                "url": w.url,
                "events": w.events,
                "enabled": w.enabled,
                "created_at": w.created_at,
            })
        })
        .collect();
    let deliveries = app.store.list_webhook_deliveries(50)?;
    Ok(ok_json(
        StatusCode::OK,
        json!({"webhooks": hooks, "deliveries": deliveries}),
    ))
}

pub async fn create_webhook(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<WebhookCreateRequest>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Ok(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "name is required (max 100 chars)",
        ));
    }
    let url = body.url.trim();
    if let Err(e) = validate_webhook_url(url) {
        return Ok(api_error(StatusCode::BAD_REQUEST, "invalid_request", &e));
    }
    let secret = match body.secret.filter(|s| !s.trim().is_empty()) {
        Some(s) => s,
        None => crypto::hex(&crypto::random_token()?),
    };
    let events = body
        .events
        .unwrap_or_else(|| "*".into())
        .split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let id = app
        .store
        .create_webhook(name, url, &secret, &events, body.enabled.unwrap_or(true))?;
    app.store.audit(
        "api_webhook_created",
        &token.created_by,
        "",
        &format!("{id} {name}"),
    )?;
    Ok(ok_json(
        StatusCode::CREATED,
        json!({"id": id, "secret": secret}),
    ))
}

pub async fn delete_webhook(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let existed = app.store.delete_webhook(id)?;
    if existed {
        app.store.audit(
            "api_webhook_deleted",
            &token.created_by,
            "",
            &id.to_string(),
        )?;
    }
    Ok(ok_json(
        StatusCode::OK,
        json!({"deleted": id, "existed": existed}),
    ))
}

pub async fn test_webhook(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let _token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let Some(hook) = app.store.list_webhooks()?.into_iter().find(|w| w.id == id) else {
        return Ok(api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such webhook",
        ));
    };
    let (status, err) = tokio::task::spawn_blocking(move || {
        let http = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(5))
            .redirects(0)
            .build();
        crate::webhooks::send_test(&hook, &http)
    })
    .await
    .map_err(|e| AppError::from(anyhow::anyhow!("webhook test task failed: {e}")))?;
    Ok(ok_json(
        StatusCode::OK,
        json!({"status_code": status, "error": err}),
    ))
}

pub async fn list_keys(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    crate::issuer::ensure_jwt_key(&app.store)?;
    let keys: Vec<Value> = app
        .store
        .list_jwt_keys()?
        .into_iter()
        .map(|k| {
            json!({
                "kid": k.kid,
                "active": k.retired_at == 0,
                "created_at": k.created_at,
                "retired_at": k.retired_at,
            })
        })
        .collect();
    Ok(ok_json(StatusCode::OK, json!({"keys": keys})))
}

pub async fn rotate_keys(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let key = crate::issuer::rotate_jwt_key(&app.store)?;
    app.store
        .audit("api_jwt_key_rotated", &token.created_by, "", &key.kid)?;
    Ok(ok_json(
        StatusCode::OK,
        json!({"kid": key.kid, "created_at": key.created_at}),
    ))
}

pub async fn list_api_tokens(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    Ok(ok_json(
        StatusCode::OK,
        json!({"tokens": app.store.list_api_tokens()?}),
    ))
}

#[derive(Deserialize)]
pub struct ApiTokenRequest {
    pub name: String,
    pub scopes: Option<String>,
    pub expires_in_days: Option<i64>,
}

pub async fn create_api_token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<ApiTokenRequest>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Ok(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "name is required (max 100 chars)",
        ));
    }
    let scopes = body.scopes.unwrap_or_else(|| "read".into());
    let scopes = scopes
        .split([',', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    for s in scopes.split(',') {
        if !ADMIN_SCOPES.contains(&s) {
            return Ok(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "unknown scope (use admin or read)",
            ));
        }
    }
    let expires_at = body
        .expires_in_days
        .filter(|d| *d > 0)
        .map(|d| crate::now() + d * 86400)
        .unwrap_or(0);
    let (id, raw) = app
        .store
        .create_api_token(name, &scopes, &token.created_by, expires_at)?;
    app.store
        .audit("api_token_created", &token.created_by, "", name)?;
    Ok(ok_json(
        StatusCode::CREATED,
        json!({"id": id, "name": name, "scopes": scopes, "token": raw}),
    ))
}

pub async fn delete_api_token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let existed = app.store.delete_api_token(id)?;
    if existed {
        app.store
            .audit("api_token_deleted", &token.created_by, "", &id.to_string())?;
    }
    Ok(ok_json(
        StatusCode::OK,
        json!({"deleted": id, "existed": existed}),
    ))
}

#[derive(Deserialize)]
pub struct ServiceTokenCreateRequest {
    pub name: String,
    pub expires_in_days: Option<i64>,
}

pub async fn list_service_tokens(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Err(resp) = require_api(&app, &headers, false) {
        return Ok(resp);
    }
    let tokens = app.store.list_service_tokens()?;
    Ok(ok_json(StatusCode::OK, json!({ "service_tokens": tokens })))
}

pub async fn create_service_token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<ServiceTokenCreateRequest>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Ok(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "name must be 1-80 characters",
        ));
    }
    let expires_at = body
        .expires_in_days
        .filter(|d| *d > 0)
        .map(|d| crate::now().saturating_add(d.saturating_mul(86400)))
        .unwrap_or(0);
    let client_id = format!(
        "amst_{}",
        crate::crypto::hex(&crate::crypto::random_token()?[..12])
    );
    let client_secret = crate::crypto::hex(&crate::crypto::random_token()?);
    let secret_hash = crate::crypto::hex(&crate::crypto::token_hash(client_secret.as_bytes()));
    let id = app.store.create_service_token(
        name,
        &client_id,
        &secret_hash,
        &token.created_by,
        expires_at,
        crate::now(),
    )?;
    app.store
        .audit("service_token_created", &token.created_by, "", &client_id)?;
    Ok(ok_json(
        StatusCode::CREATED,
        json!({
            "id": id,
            "name": name,
            "client_id": client_id,
            "client_secret": client_secret,
            "expires_at": expires_at,
        }),
    ))
}

pub async fn delete_service_token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let token = match require_api(&app, &headers, true) {
        Ok(t) => t,
        Err(resp) => return Ok(resp),
    };
    let existed = app.store.delete_service_token(id)?;
    if existed {
        app.store.audit(
            "service_token_deleted",
            &token.created_by,
            "",
            &id.to_string(),
        )?;
    }
    Ok(ok_json(
        StatusCode::OK,
        json!({"deleted": id, "existed": existed}),
    ))
}

pub async fn openapi() -> Response {
    let spec = json!({
        "openapi": "3.0.3",
        "info": {
            "title": "AuthMonkey Admin API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Bearer-token authenticated admin API. Create tokens in the admin console or via POST /api/admin/v1/api-tokens."
        },
        "servers": [{"url": "/api/admin/v1"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"}
            }
        },
        "security": [{"bearerAuth": []}],
        "paths": {
            "/openapi.json": {"get": {"summary": "OpenAPI spec", "security": []}},
            "/users": {"get": {"summary": "List users"}, "post": {"summary": "Create user"}},
            "/users/{username}": {"get": {"summary": "Get user"}, "patch": {"summary": "Update user"}, "delete": {"summary": "Delete user"}},
            "/users/{username}/password": {"post": {"summary": "Reset password"}},
            "/users/{username}/mfa-reset": {"post": {"summary": "Reset TOTP/recovery/passkeys"}},
            "/users/{username}/unlock": {"post": {"summary": "Clear lockouts"}},
            "/users/{username}/sessions-revoke": {"post": {"summary": "Revoke sessions and tokens"}},
            "/users/{username}/impersonate": {"post": {"summary": "Create an impersonation session token"}},
            "/audit": {"get": {"summary": "List audit events"}},
            "/clients": {"get": {"summary": "List OAuth clients"}},
            "/clients/{id}": {"delete": {"summary": "Delete client and tokens"}},
            "/clients/{id}/rotate-secret": {"post": {"summary": "Rotate a non-config client secret"}},
            "/webhooks": {"get": {"summary": "List webhooks"}, "post": {"summary": "Create webhook"}},
            "/webhooks/{id}": {"delete": {"summary": "Delete webhook"}},
            "/webhooks/{id}/test": {"post": {"summary": "Send test webhook"}},
            "/keys": {"get": {"summary": "List JWT signing keys"}},
            "/keys/rotate": {"post": {"summary": "Rotate JWT signing key"}},
            "/api-tokens": {"get": {"summary": "List admin API tokens"}, "post": {"summary": "Create admin API token"}},
            "/api-tokens/{id}": {"delete": {"summary": "Revoke admin API token"}},
            "/service-tokens": {"get": {"summary": "List Cloudflare Access-style service tokens"}, "post": {"summary": "Create service token"}},
            "/service-tokens/{id}": {"delete": {"summary": "Revoke service token"}}
        }
    });
    ok_json(StatusCode::OK, spec)
}
