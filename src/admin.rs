//! Admin console: full user lifecycle, groups, audit viewer, OAuth clients.
//! Only members of the `admins` group get past /admin's gate.

use std::sync::Arc;

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;

use crate::selfservice;
use crate::store::StoreError;
use crate::templates::{
    AdminAuditView, AdminClientView, AdminSessionView, AdminTpl, AdminUserAppView, AdminUserTpl,
    AdminUserView,
};
use crate::web::{App, AppError, hash_bounded, message_page, page, validate_password_async};

/// Admin forms can pass a return path, but only within the admin console.
fn safe_next(next: Option<&str>, fallback: &str) -> String {
    if let Some(n) = next.filter(|n| {
        n.len() <= 300
            && n.starts_with("/admin")
            && !n.starts_with("//")
            && !n.contains('\\')
            && !n.bytes().any(|b| b < 0x20 || b == 0x7f)
    }) {
        n.to_string()
    } else {
        fallback.to_string()
    }
}

fn admin_redirect(next: Option<&str>, fallback: &str) -> Response {
    Redirect::to(&safe_next(next, fallback)).into_response()
}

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

#[derive(Deserialize, Default)]
pub struct AdminQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub mfa: Option<String>,
    pub aq: Option<String>,
}

/// GET /admin — user directory (searchable/filterable), audit, OAuth clients.
pub async fn admin_page(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(params): Query<AdminQuery>,
) -> Result<Response, AppError> {
    let (user, token_hash) = match require_admin(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    let all_users = app.store.list_users()?;
    let total_users = all_users.len();
    let enabled_users = all_users.iter().filter(|u| u.enabled).count();
    let mfa_users = all_users.iter().filter(|u| u.mfa_enabled).count();

    let q = params.q.unwrap_or_default().trim().to_string();
    let q_lower = q.to_lowercase();
    let status_filter = params
        .status
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let mfa_filter = params.mfa.unwrap_or_default().trim().to_ascii_lowercase();
    let users: Vec<&crate::store::UserRow> = all_users
        .iter()
        .filter(|u| {
            let matches_q = q_lower.is_empty()
                || u.username.to_lowercase().contains(&q_lower)
                || u.display_name.to_lowercase().contains(&q_lower)
                || u.email.to_lowercase().contains(&q_lower)
                || u.groups.iter().any(|g| g.to_lowercase().contains(&q_lower));
            let matches_status = match status_filter.as_str() {
                "enabled" => u.enabled,
                "disabled" => !u.enabled,
                _ => true,
            };
            let matches_mfa = match mfa_filter.as_str() {
                "yes" => u.mfa_enabled,
                "no" => !u.mfa_enabled,
                "totp" => u.totp_enabled,
                _ => true,
            };
            matches_q && matches_status && matches_mfa
        })
        .collect();
    let shown_users = users.len();
    let user_views: Vec<AdminUserView> = users
        .iter()
        .map(|u| AdminUserView {
            username: &u.username,
            display: &u.display_name,
            email: &u.email,
            enabled: u.enabled,
            totp_enabled: u.totp_enabled,
            mfa_enabled: u.mfa_enabled,
            groups: &u.groups,
        })
        .collect();

    let aq = params.aq.unwrap_or_default().trim().to_string();
    let aq_lower = aq.to_lowercase();
    let audit = app.store.list_audit(300)?;
    let audit_views: Vec<AdminAuditView> = audit
        .iter()
        .filter(|(_, _, event, username, source, detail)| {
            aq_lower.is_empty()
                || event.to_lowercase().contains(&aq_lower)
                || username.to_lowercase().contains(&aq_lower)
                || source.to_lowercase().contains(&aq_lower)
                || detail.to_lowercase().contains(&aq_lower)
        })
        .take(150)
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
    let client_count = clients.len();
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
    let active_sessions = app.store.count_active_sessions(crate::now())?;
    let now = crate::now();
    let st_rows = app.store.list_service_tokens()?;
    let service_token_views: Vec<crate::templates::AdminServiceTokenView> = st_rows
        .into_iter()
        .map(|st| crate::templates::AdminServiceTokenView {
            id: st.id,
            name: st.name,
            client_id: st.client_id,
            created_by: st.created_by,
            expires: if st.expires_at == 0 {
                "never".to_string()
            } else if st.expires_at <= now {
                "expired".to_string()
            } else {
                format!("in {}d", (st.expires_at - now) / 86400)
            },
            last_seen: if st.last_seen_at == 0 {
                "never".to_string()
            } else {
                crate::selfservice::fmt_age(now, st.last_seen_at)
            },
        })
        .collect();
    let policy_views: Vec<crate::templates::AdminPolicyView> = app
        .cfg
        .policies
        .iter()
        .map(|p| {
            let mut parts = Vec::new();
            if !p.groups.is_empty() {
                parts.push(format!("groups=[{}]", p.groups.join(", ")));
            }
            if !p.include.is_empty() {
                parts.push(format!("include={}", p.include.len()));
            }
            if !p.require.is_empty() {
                parts.push(format!("require={}", p.require.len()));
            }
            if !p.exclude.is_empty() {
                parts.push(format!("exclude={}", p.exclude.len()));
            }
            crate::templates::AdminPolicyView {
                host: p.host.clone(),
                paths: if p.paths.is_empty() {
                    "*".to_string()
                } else {
                    p.paths.join(", ")
                },
                action: p.action.clone(),
                summary: if parts.is_empty() {
                    "any authenticated user".to_string()
                } else {
                    parts.join(" · ")
                },
                require_mfa: p.require_mfa.unwrap_or_else(|| app.cfg.mfa_required()),
            }
        })
        .collect();
    let mut geo_parts = Vec::new();
    if !app.cfg.security.country_allowlist.is_empty() {
        geo_parts.push(format!(
            "allow countries: {}",
            app.cfg.security.country_allowlist.join(",")
        ));
    }
    if !app.cfg.security.country_denylist.is_empty() {
        geo_parts.push(format!(
            "deny countries: {}",
            app.cfg.security.country_denylist.join(",")
        ));
    }
    if !app.cfg.security.ip_allowlist.is_empty() {
        geo_parts.push(format!(
            "allow IPs: {}",
            app.cfg.security.ip_allowlist.len()
        ));
    }
    if !app.cfg.security.ip_denylist.is_empty() {
        geo_parts.push(format!("deny IPs: {}", app.cfg.security.ip_denylist.len()));
    }
    let geo_summary = if geo_parts.is_empty() {
        "none (all countries & IPs allowed)".to_string()
    } else {
        geo_parts.join(" · ")
    };
    let api_token_rows = app.store.list_api_tokens()?;
    let api_token_views: Vec<crate::templates::AdminApiTokenView> = api_token_rows
        .into_iter()
        .map(|t| crate::templates::AdminApiTokenView {
            id: t.id,
            name: t.name,
            scopes: t.scopes,
            created_by: t.created_by,
            expires: if t.expires_at == 0 {
                "never".to_string()
            } else if t.expires_at <= now {
                "expired".to_string()
            } else {
                format!("in {}d", (t.expires_at - now) / 86400)
            },
            last_used: if t.last_used_at == 0 {
                "—".to_string()
            } else {
                crate::selfservice::fmt_age(now, t.last_used_at)
            },
        })
        .collect();
    let _ = crate::issuer::ensure_jwt_key(&app.store);
    let jwt_key_views: Vec<crate::templates::AdminJwtKeyView> = app
        .store
        .list_jwt_keys()
        .unwrap_or_default()
        .into_iter()
        .map(|k| crate::templates::AdminJwtKeyView {
            kid: k.kid,
            status: if k.retired_at == 0 {
                "active".to_string()
            } else {
                "retired".to_string()
            },
            created: crate::selfservice::fmt_age(now, k.created_at),
        })
        .collect();
    page(
        AdminTpl {
            username: &user.username,
            users: &user_views,
            audit: &audit_views,
            clients: &client_views,
            service_tokens: &service_token_views,
            api_tokens: &api_token_views,
            jwt_keys: &jwt_key_views,
            policies: &policy_views,
            db_backend: app.store.backend_name(),
            cache_backend: app.cache.backend_name(),
            turnstile_enabled: app.cfg.security.turnstile_enabled(),
            geo_summary: &geo_summary,
            csrf: &csrf,
            q: &q,
            status_filter: &status_filter,
            mfa_filter: &mfa_filter,
            aq: &aq,
            total_users,
            enabled_users,
            mfa_users,
            shown_users,
            active_sessions,
            client_count,
        },
        StatusCode::OK,
    )
}

/// GET /admin/users/{username} — full user detail, credentials, sessions, apps, audit.
pub async fn admin_user_page(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Path(raw): Path<String>,
) -> Result<Response, AppError> {
    let (admin, token_hash) = match require_admin(&app, &jar).await {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let Some(username) = clean_username(&raw) else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    let Some(target) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    let now = crate::now();
    let groups = app.store.list_groups_for_username(&target.username)?;
    let sessions: Vec<AdminSessionView> = app
        .store
        .list_user_sessions(target.id)?
        .into_iter()
        .map(|(sid, _created, seen, _exp)| AdminSessionView {
            sid,
            seen: format!("last used {}", crate::selfservice::fmt_age(now, seen)),
        })
        .collect();
    let apps: Vec<AdminUserAppView> = app
        .store
        .list_consents(target.id)?
        .into_iter()
        .map(|(client_id, name, scopes)| AdminUserAppView {
            client_id,
            name,
            scopes: scopes.replace(',', ", "),
        })
        .collect();
    let passkeys = app.store.list_webauthn_credentials(target.id)?;
    let links = app.store.list_links(target.id)?;
    let recovery_remaining = app.store.count_unused_recovery_codes(target.id)?;
    let required_actions = app.store.list_required_actions(target.id)?;
    let needs = |a: &str| required_actions.iter().any(|x| x == a);
    let created_at = app
        .store
        .list_users()?
        .into_iter()
        .find(|u| u.username == target.username)
        .map(|u| u.created_at)
        .unwrap_or(0);
    let created = if created_at > 0 {
        format!("{} ago", crate::selfservice::fmt_age(now, created_at))
    } else {
        "unknown".into()
    };
    let audit = app.store.list_user_audit(&target.username, 60)?;
    let audit_views: Vec<AdminAuditView> = audit
        .iter()
        .map(|(id, ts, event, username, source, detail)| AdminAuditView {
            id: *id,
            ts: crate::selfservice::fmt_age(now, *ts),
            event,
            username,
            source,
            detail,
        })
        .collect();
    page(
        AdminUserTpl {
            admin: &admin.username,
            username: &target.username,
            display: &target.display_name,
            email: &target.email,
            email_verified: target.email_verified,
            enabled: target.enabled,
            totp_enabled: target.totp_enabled,
            recovery_remaining,
            created,
            groups: &groups,
            needs_change_password: needs("change_password"),
            needs_update_profile: needs("update_profile"),
            needs_enroll_mfa: needs("enroll_mfa"),
            needs_verify_email: needs("verify_email"),
            needs_accept_terms: needs("accept_terms"),
            sessions: &sessions,
            apps: &apps,
            passkeys: &passkeys,
            links: &links,
            audit: &audit_views,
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
    pub next: Option<String>,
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
}

#[derive(Deserialize)]
pub struct UserCreateForm {
    pub username: Option<String>,
    pub password: Option<String>,
    pub display: Option<String>,
    pub email: Option<String>,
    pub groups: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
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
    if let Err(msg) = validate_password_async(&app, None, password.clone()).await {
        return Ok(message_page(StatusCode::BAD_REQUEST, "Admin", msg));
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
}

#[derive(Deserialize)]
pub struct UserActionForm {
    pub username: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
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
    Ok(admin_redirect(None, "/admin"))
}

#[derive(Deserialize)]
pub struct UserPasswordForm {
    pub username: Option<String>,
    pub password: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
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
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    if let Err(msg) = validate_password_async(&app, Some(user.id), password.clone()).await {
        return Ok(message_page(StatusCode::BAD_REQUEST, "Admin", msg));
    }
    let Some(hash) = hash_bounded(&app, password).await else {
        return Ok(message_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Admin",
            "The server is busy right now. Wait a moment and try again.".into(),
        ));
    };
    app.store
        .set_password_with_history(&user.username, &hash, app.cfg.password_history_limit())?;
    app.store
        .remove_required_action(user.id, "change_password")?;
    app.store.delete_all_sessions(user.id)?;
    app.store.revoke_all_user_tokens(user.id)?;
    app.store
        .clear_user_throttles(&user.username, &user.email)?;
    let _ = app
        .store
        .audit("admin_password_reset", &admin.username, "", &user.username);
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
}

#[derive(Deserialize)]
pub struct UserToggleForm {
    pub username: Option<String>,
    pub enabled: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
}

#[derive(Deserialize)]
pub struct UserProfileForm {
    pub username: Option<String>,
    pub display: Option<String>,
    pub email: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
}

#[derive(Deserialize)]
pub struct PasskeyDeleteForm {
    pub username: Option<String>,
    pub id: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
}

/// POST /admin/users/passkey-delete — remove one passkey credential.
pub async fn users_passkey_delete(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<PasskeyDeleteForm>,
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
    let Some(id) = f.id.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "id is required.".into(),
        ));
    };
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    if app.store.delete_webauthn_credential(id, user.id)? {
        let _ = app.store.audit(
            "admin_passkey_removed",
            &admin.username,
            "",
            &format!("{username} {id}"),
        );
    }
    let fallback = format!("/admin/users/{username}");
    Ok(admin_redirect(f.next.as_deref(), &fallback))
}

#[derive(Deserialize)]
pub struct IdentityUnlinkForm {
    pub username: Option<String>,
    pub source: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
}

/// POST /admin/users/identity-unlink — remove a linked upstream identity.
pub async fn users_identity_unlink(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<IdentityUnlinkForm>,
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
    let Some(source) = f.source.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "source is required.".into(),
        ));
    };
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    if app.store.unlink_identity(user.id, source)? {
        let _ = app.store.audit(
            "admin_identity_unlinked",
            &admin.username,
            "",
            &format!("{username} {source}"),
        );
    }
    let fallback = format!("/admin/users/{username}");
    Ok(admin_redirect(f.next.as_deref(), &fallback))
}

#[derive(Deserialize)]
pub struct AppRevokeForm {
    pub username: Option<String>,
    pub client_id: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
}

/// POST /admin/users/app-revoke — revoke an authorized application grant.
pub async fn users_app_revoke(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<AppRevokeForm>,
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
    let Some(user) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    app.store.revoke_consent(user.id, client_id)?;
    let _ = app.store.audit(
        "admin_app_revoked",
        &admin.username,
        "",
        &format!("{username} {client_id}"),
    );
    let fallback = format!("/admin/users/{username}");
    Ok(admin_redirect(f.next.as_deref(), &fallback))
}

#[derive(Deserialize)]
pub struct ClientForm {
    pub client_id: Option<String>,
    pub action: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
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
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
}

#[derive(Deserialize)]
pub struct ImpersonateForm {
    pub username: Option<String>,
    pub csrf: Option<String>,
}

pub async fn users_impersonate(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<ImpersonateForm>,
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
            "You cannot impersonate yourself.".into(),
        ));
    }
    let Some(target) = app.store.find_user(&username)? else {
        return Ok(message_page(
            StatusCode::NOT_FOUND,
            "Admin",
            "No such user.".into(),
        ));
    };
    if !target.enabled {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Cannot impersonate a disabled account.".into(),
        ));
    }
    let Some(admin_token_hex) = jar.get(app.cfg.cookie_name()).map(|c| c.value().to_owned()) else {
        return Ok(message_page(
            StatusCode::UNAUTHORIZED,
            "Admin",
            "Admin session cookie missing.".into(),
        ));
    };
    let raw = crate::crypto::random_token()?;
    let now = crate::now();
    let (ip, ua) = crate::web::client_meta(&headers);
    app.store.create_session_full(
        target.id,
        &crate::crypto::token_hash(&raw),
        now,
        app.cfg.session_ttl_secs as i64,
        &admin.username,
        &ip,
        &ua,
    )?;
    app.store.audit(
        "admin_impersonation_start",
        &admin.username,
        &ip,
        &target.username,
    )?;
    let jar = jar
        .add(crate::web::auth_cookie(
            &app.cfg,
            crate::web::IMPERSONATOR_COOKIE,
            &admin_token_hex,
            app.cfg.session_ttl(),
        ))
        .add(crate::web::auth_cookie(
            &app.cfg,
            app.cfg.cookie_name(),
            &crate::crypto::hex(&raw),
            app.cfg.session_ttl(),
        ));
    Ok((jar, Redirect::to("/account").into_response()).into_response())
}

#[derive(Deserialize)]
pub struct RequiredActionsForm {
    pub username: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
    pub change_password: Option<String>,
    pub update_profile: Option<String>,
    pub enroll_mfa: Option<String>,
    pub accept_terms: Option<String>,
    pub verify_email: Option<String>,
}

pub async fn users_required_actions(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<RequiredActionsForm>,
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
    let mut actions = Vec::new();
    for (present, name) in [
        (f.change_password.is_some(), "change_password"),
        (f.update_profile.is_some(), "update_profile"),
        (f.enroll_mfa.is_some(), "enroll_mfa"),
        (f.accept_terms.is_some(), "accept_terms"),
        (f.verify_email.is_some(), "verify_email"),
    ] {
        if present {
            actions.push(name.to_string());
        }
    }
    app.store.set_required_actions(user.id, &actions)?;
    let _ = app.store.audit(
        "admin_required_actions_updated",
        &admin.username,
        "",
        &format!("{} {:?}", user.username, actions),
    );
    Ok(admin_redirect(f.next.as_deref(), "/admin"))
}

#[derive(Deserialize)]
pub struct InviteCreateForm {
    pub email: Option<String>,
    pub groups: Option<String>,
    pub csrf: Option<String>,
    pub next: Option<String>,
}

pub async fn admin_invite_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<InviteCreateForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, f.csrf.as_deref()).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let email = f.email.unwrap_or_default().trim().to_lowercase();
    if email.is_empty() || email.len() > 254 || !email.contains('@') {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "A valid email address is required.".into(),
        ));
    }
    let groups: Vec<String> = f
        .groups
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(str::to_string)
        .collect();
    for g in &groups {
        if !crate::config::valid_group_name(g) {
            return Ok(message_page(
                StatusCode::BAD_REQUEST,
                "Admin",
                format!("Invalid group name: {g}"),
            ));
        }
    }
    let token = crate::crypto::hex(&crate::crypto::random_token()?);
    let hash = crate::crypto::hex(&crate::crypto::token_hash(token.as_bytes()));
    let now = crate::now();
    app.store.create_invitation(
        &hash,
        &email,
        &groups.join(","),
        &admin.username,
        now,
        7 * 86400,
    )?;
    let link = format!("{}/invite/{token}", app.cfg.base_url());
    app.store.audit(
        "admin_invitation_created",
        &admin.username,
        "",
        &format!("{email} groups={}", groups.join(",")),
    )?;
    match app.cfg.smtp.clone() {
        None => Ok(message_page(
            StatusCode::OK,
            "Invitation created",
            format!(
                "Email delivery is not configured. Share this invitation link with {email}: {link}"
            ),
        )),
        Some(smtp_cfg) => {
            if smtp_cfg.dev_echo.unwrap_or(false) {
                app.store.audit("invitation_email_dev", &email, "", &link)?;
            } else {
                let to = email.clone();
                let body = format!(
                    "You have been invited to create an AuthMonkey account.\n\n{link}\n\nThis invitation expires in 7 days.\n"
                );
                let sent = tokio::task::spawn_blocking(move || {
                    crate::smtp::send(&smtp_cfg, &to, "Your AuthMonkey invitation", body)
                })
                .await
                .map_err(AppError::from)?;
                if let Err(e) = sent {
                    tracing::error!(to = %email, error = %format!("{e:#}"), "invitation email failed");
                    return Ok(message_page(
                        StatusCode::BAD_GATEWAY,
                        "Invitation",
                        format!(
                            "The invitation was created but the email could not be sent: {e:#}. Share this link: {link}"
                        ),
                    ));
                }
            }
            Ok(admin_redirect(f.next.as_deref(), "/admin"))
        }
    }
}

#[derive(Deserialize)]
pub struct ServiceTokenCreateForm {
    csrf: String,
    name: String,
    ttl_days: Option<String>,
}

/// POST /admin/service-tokens/create — issue a new Cloudflare Access-style service token.
pub async fn admin_service_token_create(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<ServiceTokenCreateForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, Some(&f.csrf)).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let name = f.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "Service token name must be 1–128 characters.".into(),
        ));
    }
    let client_id = format!(
        "amst_{}",
        crate::crypto::hex(&crate::crypto::random_token()?[..12])
    );
    let client_secret = crate::crypto::hex(&crate::crypto::random_token()?);
    let secret_hash = crate::crypto::hex(&crate::crypto::token_hash(client_secret.as_bytes()));
    let now = crate::now();
    let parsed_days = f
        .ttl_days
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let expires_at = match parsed_days {
        d if d > 0 => now.saturating_add(d.saturating_mul(86400)),
        _ => 0,
    };
    app.store.create_service_token(
        name,
        &client_id,
        &secret_hash,
        &admin.username,
        expires_at,
        now,
    )?;
    let _ = app.store.audit(
        "admin_service_token_created",
        &admin.username,
        "",
        &format!("name={name} client_id={client_id}"),
    );
    Ok(message_page(
        StatusCode::OK,
        "Service token created",
        format!(
            "Store these credentials now — the secret will not be shown again.\n\nCF-Access-Client-Id: {client_id}\nCF-Access-Client-Secret: {client_secret}"
        ),
    ))
}

#[derive(Deserialize)]
pub struct ServiceTokenDeleteForm {
    csrf: String,
    id: i64,
}

/// POST /admin/service-tokens/delete — revoke a service token.
pub async fn admin_service_token_delete(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<ServiceTokenDeleteForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, Some(&f.csrf)).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    app.store.delete_service_token(f.id)?;
    let _ = app.store.audit(
        "admin_service_token_deleted",
        &admin.username,
        "",
        &format!("id={}", f.id),
    );
    Ok(Redirect::to("/admin#service-tokens").into_response())
}

#[derive(Deserialize)]
pub struct AdminApiTokenCreateForm {
    csrf: String,
    name: String,
    scopes: Option<String>,
    ttl_days: Option<String>,
}

/// POST /admin/api-tokens/create — create a Bearer API token from the Admin UI.
pub async fn admin_api_token_create(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<AdminApiTokenCreateForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, Some(&f.csrf)).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let name = f.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "API token name must be 1–80 characters.".into(),
        ));
    }
    let scopes = f.scopes.as_deref().unwrap_or("read").trim();
    let valid = !scopes.is_empty()
        && scopes
            .split([',', ' '])
            .filter(|s| !s.is_empty())
            .all(|s| s == "admin" || s == "read");
    if !valid {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Admin",
            "API token scopes must be 'read' or 'admin'.".into(),
        ));
    }
    let now = crate::now();
    let parsed_days = f
        .ttl_days
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let expires_at = if parsed_days > 0 {
        now.saturating_add(parsed_days.saturating_mul(86400))
    } else {
        0
    };
    let (_id, raw) = app
        .store
        .create_api_token(name, scopes, &admin.username, expires_at)?;
    let _ = app
        .store
        .audit("admin_api_token_created", &admin.username, "", name);
    Ok(message_page(
        StatusCode::OK,
        "API token created",
        format!(
            "Store this Bearer token now — it will not be shown again.\n\nAuthorization: Bearer {raw}"
        ),
    ))
}

#[derive(Deserialize)]
pub struct AdminIdForm {
    csrf: String,
    id: i64,
}

/// POST /admin/api-tokens/delete — revoke an API token from the Admin UI.
pub async fn admin_api_token_delete(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<AdminIdForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, Some(&f.csrf)).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    app.store.delete_api_token(f.id)?;
    let _ = app.store.audit(
        "admin_api_token_deleted",
        &admin.username,
        "",
        &format!("id={}", f.id),
    );
    Ok(Redirect::to("/admin#policies").into_response())
}

#[derive(Deserialize)]
pub struct AdminCsrfOnlyForm {
    csrf: String,
}

/// POST /admin/keys/rotate — rotate the active Ed25519 JWT signing key from the Admin UI.
pub async fn admin_key_rotate(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<AdminCsrfOnlyForm>,
) -> Result<Response, AppError> {
    let (admin, _) = match require_admin_csrf(&app, &jar, Some(&f.csrf)).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let key = crate::issuer::rotate_jwt_key(&app.store)?;
    let _ = app
        .store
        .audit("admin_jwt_key_rotated", &admin.username, "", &key.kid);
    Ok(Redirect::to("/admin#policies").into_response())
}
