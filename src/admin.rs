//! Admin console: users+groups, audit viewer, OAuth client review.
//! Only members of the `admins` group get past /admin's gate.

use std::sync::Arc;

use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::selfservice;
use crate::templates::{AdminAuditView, AdminClientView, AdminTpl, AdminUserView};
use crate::web::{App, AppError, message_page, page};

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
            groups: &u.groups,
        })
        .collect();
    let audit = app.store.list_audit(100)?;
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
    let (user, token_hash) = match require_admin(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !selfservice::check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Admin",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let (Some(username), Some(group)) = (f.username.as_deref(), f.group.as_deref()) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "username and group are required.".into(),
        ));
    };
    let username = username.trim().to_string();
    let group = group.trim().to_string();
    if username.is_empty()
        || group.is_empty()
        || !group
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Invalid username or group name.".into(),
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
pub struct ClientForm {
    pub client_id: Option<String>,
    pub action: Option<String>,
    pub csrf: Option<String>,
}

/// POST /admin/clients — revoke a client or toggle introspection rights.
pub async fn clients_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<ClientForm>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_admin(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    if !selfservice::check_csrf(&app, &token_hash, f.csrf.as_deref()).await? {
        return Ok(message_page(
            StatusCode::FORBIDDEN,
            "Admin",
            "Missing or invalid CSRF token.".into(),
        ));
    }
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
            // Kill any tokens the client still holds.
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
