//! Admin console: full user lifecycle, groups, audit viewer, OAuth clients.
//! Only members of the `admins` group get past /admin's gate.

use std::sync::Arc;

use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::selfservice;
use crate::store::StoreError;
use crate::templates::{AdminAuditView, AdminClientView, AdminTpl, AdminUserView};
use crate::web::{App, AppError, hash_bounded, message_page, page};

async fn require_admin(
    app: &Arc<App>,
    jar: &CookieJar,
) -> Result<(crate::store::SessionUser, Vec<u8>), Response> {
    let (user, token_hash) = match selfservice::require_session(app, jar).await {
        Ok(v) => v,
        Err(resp) => return Err(resp),
    };
    if !user.groups.iter().any(|g| g == "admins") {
        return Err(message_page(
            StatusCode::FORBIDDEN,
            "Admin",
            "This area is restricted to members of the admins group.".into(),
        ));
    }
    Ok((user, token_hash))
}

async fn require_admin_csrf(
    app: &Arc<App>,
    jar: &CookieJar,
    csrf: Option<&str>,
) -> Result<Result<(crate::store::SessionUser, Vec<u8>), Response>, AppError> {
    let (user, token_hash) = match require_admin(app, jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(Err(resp)),
    };
    if !selfservice::check_csrf(app, &token_hash, csrf).await? {
        return Ok(Err(message_page(
            StatusCode::FORBIDDEN,
            "Admin",
            "Missing or invalid CSRF token.".into(),
        )));
    }
    Ok(Ok((user, token_hash)))
}

fn clean_username(raw: &str) -> Option<String> {
    let username = raw.trim().to_lowercase();
    crate::config::valid_username(&username).then_some(username)
}

/// GET /admin — users, recent audit events, OAuth clients.
pub async fn admin_page(State(app): State<Arc<App>>, jar: CookieJar) -> Result<Response, AppError> {
    let (user, token_hash) = match require_admin(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    let users = app.store.list_users()?;
    let user_views: Vec<AdminUserView> = users
        .iter()
        .map(|u| AdminUserView {
            username: &u.username,
            display: &u.display_name,
            email: &u.email,
            enabled: u.enabled,
            totp_enabled: u.totp_enabled,
            groups: &u.groups,
        })
        .collect();
    let audit = app.store.list_audit(150)?;
    let audit_views: Vec<AdminAuditView> = audit
        .iter()
        .map(|(id, ts, event, username, source, detail)| AdminAuditView {
            id: *id,
            ts: crate::selfservice::fmt_age(crate::now(), *ts),
            event,
            username,
            source,
            detail,
        })
        .collect();
    let clients = app.store.list_clients()?;
    let client_joins: Vec<(String, String)> = clients
        .iter()
        .map(|c| (c.redirect_uris.join(" "), c.scopes.join(" ")))
        .collect();
    let client_views: Vec<AdminClientView> = clients
        .iter()
        .zip(&client_joins)
        .map(|(c, (uris, scopes))| AdminClientView {
            id: &c.id,
            name: &c.name,
            source: &c.source,
            redirect_uris: uris,
            scopes,
            allow_introspect: c.allow_introspect,
            allow_client_credentials: c.allow_client_credentials,
        })
        .collect();
    page(
        AdminTpl {
            username: &user.username,
            users: &user_views,
            audit: &audit_views,
            clients: &client_views,
            csrf: &csrf,
        },
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct GroupForm {
    pub username: Option<String>,
    pub group: Option<String>,
    pub action: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/groups — add or remove a group membership.
pub async fn groups_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<GroupForm>,
) -> Result<Response, AppError> {
    let (user, _token_hash) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let (Some(username), Some(group)) = (f.username.as_deref(), f.group.as_deref()) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username and group are required.".into(),
        ));
    };
    let Some(username) = clean_username(username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Invalid username.".into(),
        ));
    };
    let group = group.trim().to_string();
    if !crate::config::valid_group_name(&group) {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Invalid group name.".into(),
        ));
    }
    if app.store.find_user(&username)?.is_none() {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    }
    let note = match f.action.as_deref() {
        Some("remove") => {
            app.store.remove_group(&username, &group)?;
            format!("removed {group} from {username}")
        }
        _ => {
            app.store.add_group(&username, &group)?;
            format!("added {group} to {username}")
        }
    };
    let _ = app.store.audit("admin_groups", &user.username, "", &note);
    Ok(axum::response::Redirect::to("/admin").into_response())
}

#[derive(Deserialize)]
pub struct UserCreateForm {
    pub username: Option<String>,
    pub password: Option<String>,
    pub display: Option<String>,
    pub email: Option<String>,
    pub groups: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/users/create — create a local user.
pub async fn users_create(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserCreateForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Username must be 1-64 chars of a-z0-9._-.".into(),
        ));
    };
    let password = f.password.unwrap_or_default();
    if password.len() < 8 || password.len() > 1024 {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Password must be 8-1024 characters.".into(),
        ));
    }
    let display = f.display.unwrap_or_default().trim().to_string();
    let email = f.email.unwrap_or_default().trim().to_lowercase();
    if display.chars().count() > 200
        || email.len() > 254
        || (!email.is_empty() && !email.contains('@'))
    {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Invalid display name or e-mail address.".into(),
        ));
    }
    let mut groups = Vec::new();
    for raw in f.groups.unwrap_or_default().split(',') {
        let g = raw.trim();
        if g.is_empty() {
            continue;
        }
        if !crate::config::valid_group_name(g) {
            return Ok(message_page(
                StatusCode::BAD_REQUEST,
                "Admin",
                format!("Invalid group name: {g}"),
            ));
        }
        groups.push(g.to_string());
    }
    let Some(hash) = hash_bounded(&app, password).await else {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Admin",
            "The server is busy right now. Wait a moment and try again.".into(),
        ));
    };
    match app.store.create_user(&username, &hash, &display, &email) {
        Ok(_) => {
            for group in &groups {
                app.store.add_group(&username, group)?;
            }
            let _ = app.store.audit(
                "admin_user_created",
                &admin.username,
                "",
                &format!("{username} groups=[{}]", groups.join(",")),
            );
        }
        Err(StoreError::UsernameTaken) => {
            return Ok(message_page(
                StatusCode::CONFLICT,
                "Admin",
                format!("User {username} already exists."),
            ));
        }
        Err(StoreError::EmailTaken) => {
            return Ok(message_page(
                StatusCode::CONFLICT,
                "Admin",
                "That email address is already used by another account.".into(),
            ));
        }
        Err(e) => return Err(e.into()),
    }
    Ok(axum::response::Redirect::to("/admin").into_response())
}

#[derive(Deserialize)]
pub struct UserActionForm {
    pub username: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/users/delete — delete a user and all their credentials.
pub async fn users_delete(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserActionForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username is required.".into(),
        ));
    };
    if username == admin.username {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "You cannot delete your own account from the admin console.".into(),
        ));
    }
    if app.store.delete_user(&username)? {
        let _ = app
            .store
            .audit("admin_user_deleted", &admin.username, "", &username);
    }
    Ok(axum::response::Redirect::to("/admin").into_response())
}

#[derive(Deserialize)]
pub struct UserPasswordForm {
    pub username: Option<String>,
    pub password: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/users/password — set a new local password and revoke access.
pub async fn users_password(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserPasswordForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username is required.".into(),
        ));
    };
    let password = f.password.unwrap_or_default();
    if password.len() < 8 || password.len() > 1024 {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Password must be 8-1024 characters.".into(),
        ));
    }
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    let Some(hash) = hash_bounded(&app, password).await else {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Admin",
            "The server is busy right now. Wait a moment and try again.".into(),
        ));
    };
    app.store.set_password(&user.username, &hash)?;
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    let _ = app
        .store
        .audit("admin_password_reset", &admin.username, "", &user.username);
    Ok(axum::response::Redirect::to("/admin").into_response())
}

#[derive(Deserialize)]
pub struct UserToggleForm {
    pub username: Option<String>,
    pub enabled: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/users/toggle — enable or disable an account.
pub async fn users_toggle(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserToggleForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username is required.".into(),
        ));
    };
    let enabled = matches!(
        f.enabled.as_deref().map(str::trim),
        Some("1" | "on" | "true" | "yes")
    );
    if !enabled && username == admin.username {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "You cannot disable your own account from the admin console.".into(),
        ));
    }
    if !app.store.set_enabled(&username, enabled)? {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    }
    let note = format!("{username} enabled={enabled}");
    let _ = app
        .store
        .audit("admin_user_toggled", &admin.username, "", &note);
    Ok(axum::response::Redirect::to("/admin").into_response())
}

/// POST /admin/users/mfa-reset — clear TOTP, recovery codes, and passkeys.
pub async fn users_mfa_reset(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserActionForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username is required.".into(),
        ));
    };
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    app.store.set_totp_enabled(&user.username, false)?;
    let removed = app.store.delete_all_webauthn_credentials(user.id)?;
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    let note = format!("{username} passkeys_removed={removed}");
    let _ = app
        .store
        .audit("admin_mfa_reset", &admin.username, "", &note);
    Ok(axum::response::Redirect::to("/admin").into_response())
}

/// POST /admin/users/unlock — clear login/TOTP throttle buckets.
pub async fn users_unlock(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserActionForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username is required.".into(),
        ));
    };
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    let _ = app
        .store
        .audit("admin_user_unlocked", &admin.username, "", &user.username);
    Ok(axum::response::Redirect::to("/admin").into_response())
}

/// POST /admin/users/revoke — sign out all sessions and OAuth tokens.
pub async fn users_revoke(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserActionForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username is required.".into(),
        ));
    };
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    let _ = app
        .store
        .audit("admin_user_revoked", &admin.username, "", &user.username);
    Ok(axum::response::Redirect::to("/admin").into_response())
}

#[derive(Deserialize)]
pub struct UserProfileForm {
    pub username: Option<String>,
    pub display: Option<String>,
    pub email: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/users/profile — edit display name and e-mail address.
pub async fn users_profile(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<UserProfileForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = f.username.as_deref().and_then(clean_username) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username is required.".into(),
        ));
    };
    let display = f.display.unwrap_or_default().trim().to_string();
    let email = f.email.unwrap_or_default().trim().to_lowercase();
    if display.chars().count() > 200
        || email.len() > 254
        || (!email.is_empty() && !email.contains('@'))
    {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Invalid display name or e-mail address.".into(),
        ));
    }
    match app.store.set_user_profile(&username, &display, &email) {
        Ok(true) => {}
        Ok(false) => {
            return Ok(message_page(
                StatusCode::NOT_FOUND,
                "Admin",
                "No such user.".into(),
            ));
        }
        Err(StoreError::EmailTaken) => {
            return Ok(message_page(
                StatusCode::CONFLICT,
                "Admin",
                "That email address is already used by another account.".into(),
            ));
        }
        Err(e) => return Err(e.into()),
    }
    let note = format!("{username} profile updated");
    let _ = app
        .store
        .audit("admin_user_profile", &admin.username, "", &note);
    Ok(axum::response::Redirect::to("/admin").into_response())
}

#[derive(Deserialize)]
pub struct ClientForm {
    pub client_id: Option<String>,
    pub action: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/clients — revoke a client or toggle its capabilities.
pub async fn clients_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<ClientForm>,
) -> Result<Response, AppError> {
    let (user, _token_hash) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(client_id) = f
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "client_id is required.".into(),
        ));
    };
    match f.action.as_deref() {
        Some("revoke") => {
            let existed = app.store.delete_client(client_id)?;
            let _ = app.store.revoke_all_client_tokens(client_id);
            if existed {
                let _ = app
                    .store
                    .audit("admin_client_revoked", &user.username, "", client_id);
            }
        }
        Some("toggle_introspect") => {
            let allow = !app
                .store
                .find_client(client_id)?
                .map(|c| c.allow_introspect)
                .unwrap_or(false);
            let changed = app.store.set_client_introspect(client_id, allow)?;
            if changed {
                let _ = app.store.audit(
                    "admin_client_introspect",
                    &user.username,
                    "",
                    &format!("{client_id} allow={allow}"),
                );
            }
        }
        Some("toggle_credentials") => {
            let allow = !app
                .store
                .find_client(client_id)?
                .map(|c| c.allow_client_credentials)
                .unwrap_or(false);
            let changed = app.store.set_client_credentials(client_id, allow)?;
            if changed {
                let _ = app.store.audit(
                    "admin_client_credentials",
                    &user.username,
                    "",
                    &format!("{client_id} allow={allow}"),
                );
            }
        }
        _ => {
            return Ok(message_page(
                StatusCode::BAD_REQUEST,
                "Admin",
                "Unknown action.".into(),
            ));
        }
    }
    Ok(axum::response::Redirect::to("/admin").into_response())
}
