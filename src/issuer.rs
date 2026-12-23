//! OAuth 2.1 / OIDC-flavored authorization server: the half that lets MCP
//! servers and other apps authenticate against AuthMonkey. Discovery, RFC
//! 7591 dynamic client registration, /authorize with a consent screen,
//! /token (authorization_code + refresh_token + client_credentials),
//! RFC 7662 introspection and RFC 7009 revocation.
//!
//! Access and refresh tokens are opaque random values stored as SHA-256
//! digests, same discipline as sessions; MCP servers validate them by
//! calling /introspect with their client credentials.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Form, OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::crypto;
use crate::store::{Client, RefreshOutcome, Store};
use crate::templates::{ConsentTpl, ScopeView};
use crate::web::{App, AppError, current_session, message_page, page, percent_encode};

pub const SUPPORTED_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "groups",
    "offline_access",
    "mcp",
];
const ACCESS_TTL: i64 = 3600;
const REFRESH_TTL: i64 = 30 * 86400;
const PAR_TTL: i64 = 90;
const CHALLENGE_LEN: usize = 43;

// ---- startup: sync config-pinned clients into the database ----

pub fn sync_config_clients(cfg: &Config, store: &Store) {
    for c in &cfg.clients {
        let secret_hash = match &c.secret_env {
            Some(env) => match std::env::var(env) {
                Ok(s) if !s.is_empty() => crypto::hex(&crypto::token_hash(s.as_bytes())),
                _ => {
                    tracing::error!(client = %c.id, env = %env, "client secret env missing; client NOT registered");
                    continue;
                }
            },
            None => String::new(),
        };
        let client = Client {
            id: c.id.clone(),
            name: c.name.clone(),
            secret_hash,
            redirect_uris: c.redirect_uris.clone(),
            scopes: c.scopes.clone().unwrap_or_else(|| vec!["mcp".into()]),
            allow_client_credentials: c.allow_client_credentials.unwrap_or(false),
            allow_introspect: c.allow_introspect.unwrap_or(false),
            source: "config".into(),
        };
        if let Err(e) = store.upsert_client(&client) {
            tracing::error!(client = %c.id, error = %format!("{e:#}"), "failed to register config client");
        }
    }
}

// ---- CORS for browser-based MCP & OAuth clients ----

pub fn apply_cors(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::HeaderValue::from_static(
            "Authorization, Content-Type, Accept, MCP-Protocol-Version",
        ),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        header::HeaderValue::from_static("86400"),
    );
}

pub async fn cors_preflight() -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    apply_cors(&mut resp);
    resp
}

// ---- discovery ----

pub async fn metadata(State(app): State<Arc<App>>) -> Response {
    let base = app.cfg.base_url();
    let mut meta = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "pushed_authorization_request_endpoint": format!("{base}/par"),
        "device_authorization_endpoint": format!("{base}/device_authorization"),
        "require_pushed_authorization_requests": false,
        "token_endpoint": format!("{base}/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "introspection_endpoint": format!("{base}/introspect"),
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "revocation_endpoint": format!("{base}/revoke"),
        "end_session_endpoint": format!("{base}/logout"),
        "scopes_supported": SUPPORTED_SCOPES,
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:device_code",
        ],
        "subject_types_supported": ["public", "pairwise"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "at_hash", "name", "email", "groups", "nonce"],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["none", "login", "consent"],
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
    });
    if app.cfg.dcr_enabled() {
        meta["registration_endpoint"] = json!(format!("{base}/register"));
    }
    let mut resp = Json(meta).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    apply_cors(&mut resp);
    resp
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata (root).
pub async fn protected_resource_metadata(State(app): State<Arc<App>>) -> Response {
    protected_resource_metadata_for(&app, None)
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata for a sub-path resource
/// (`/.well-known/oauth-protected-resource/{*path}`).
pub async fn protected_resource_metadata_subpath(
    State(app): State<Arc<App>>,
    Path(subpath): Path<String>,
) -> Response {
    let trimmed = subpath.trim_start_matches('/');
    protected_resource_metadata_for(&app, (!trimmed.is_empty()).then_some(trimmed))
}

fn protected_resource_metadata_for(app: &App, subpath: Option<&str>) -> Response {
    let base = app.cfg.base_url();
    let resource = match subpath {
        Some(p) => format!("{base}/{p}"),
        None => base.to_string(),
    };
    let meta = json!({
        "resource": resource,
        "authorization_servers": [base],
        "scopes_supported": SUPPORTED_SCOPES,
        "bearer_methods_supported": ["header"],
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
    });
    let mut resp = Json(meta).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    apply_cors(&mut resp);
    resp
}

/// RFC 8037-style JWKS document for the active signing key plus recently
/// retired keys (so rotations do not immediately invalidate old tokens).
pub async fn jwks(State(app): State<Arc<App>>) -> Response {
    let keys = match jwt_keys_for_jwks(&app.store) {
        Ok(k) if !k.is_empty() => k,
        Ok(_) => {
            tracing::error!("jwks: no signing keys");
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"keys": []}))).into_response();
        }
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "jwks: key lookup failed");
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"keys": []}))).into_response();
        }
    };
    let jwks: Vec<serde_json::Value> = keys
        .iter()
        .filter_map(|k| {
            Some(json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": k.kid,
                "x": crypto::jwt_jwk_x(&k.seed)?,
            }))
        })
        .collect();
    let mut resp = Json(json!({ "keys": jwks })).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("public, max-age=300"),
    );
    apply_cors(&mut resp);
    resp
}

// ---- shared helpers ----

const JWT_SEED_KV: &str = "jwt_ed25519_seed";
const JWT_RETIRED_GRACE_SECS: i64 = 7 * 86400;

/// The active Ed25519 signing key, initialized from the legacy config_kv
/// seed (or a fresh random seed) on first use.
pub fn ensure_jwt_key(store: &Store) -> anyhow::Result<crate::store::JwtKeyRow> {
    if let Some(active) = store
        .list_jwt_keys()?
        .into_iter()
        .find(|k| k.retired_at == 0)
    {
        return Ok(active);
    }
    let seed = match store.kv_get(JWT_SEED_KV)? {
        Some(s) if !s.is_empty() => s,
        _ => {
            let s = crypto::hex(&crypto::random_token()?);
            store.kv_get_or_init(JWT_SEED_KV, &s)?;
            s
        }
    };
    let kid = crypto::jwt_kid(&seed).ok_or_else(|| anyhow::anyhow!("invalid JWT seed"))?;
    let created_at = crate::now();
    store.add_jwt_key(&kid, &seed, created_at)?;
    Ok(crate::store::JwtKeyRow {
        kid,
        seed,
        created_at,
        retired_at: 0,
    })
}

/// The persisted Ed25519 seed (hex) used for signing new tokens.
pub fn jwt_seed(store: &Store) -> anyhow::Result<String> {
    Ok(ensure_jwt_key(store)?.seed)
}

/// Retire the current signing key and create a new active one.
pub fn rotate_jwt_key(store: &Store) -> anyhow::Result<crate::store::JwtKeyRow> {
    ensure_jwt_key(store)?;
    let now = crate::now();
    store.retire_jwt_keys(now)?;
    let seed = crypto::hex(&crypto::random_token()?);
    let kid = crypto::jwt_kid(&seed).ok_or_else(|| anyhow::anyhow!("invalid JWT seed"))?;
    store.add_jwt_key(&kid, &seed, now)?;
    Ok(crate::store::JwtKeyRow {
        kid,
        seed,
        created_at: now,
        retired_at: 0,
    })
}

/// Keys published in JWKS: active keys plus retired keys inside the grace window.
pub fn jwt_keys_for_jwks(store: &Store) -> anyhow::Result<Vec<crate::store::JwtKeyRow>> {
    let now = crate::now();
    Ok(store
        .list_jwt_keys()?
        .into_iter()
        .filter(|k| k.retired_at == 0 || k.retired_at > now - JWT_RETIRED_GRACE_SECS)
        .collect())
}

/// Verify a compact JWT against any known signing key (active or retired) and check `exp`.
pub fn jwt_verify_any(store: &Store, token: &str) -> anyhow::Result<bool> {
    let now = crate::now();
    for key in store.list_jwt_keys()? {
        if let Some(claims) = crypto::jwt_verify(&key.seed, token) {
            if let Some(exp) = claims.get("exp").and_then(|v| v.as_i64())
                && exp < now
            {
                return Ok(false);
            }
            return Ok(true);
        }
    }
    Ok(false)
}

/// Verify a JWT against any known signing key and return its claims if unexpired.
pub fn jwt_verify_claims(store: &Store, token: &str) -> Option<serde_json::Value> {
    let now = crate::now();
    for key in store.list_jwt_keys().unwrap_or_default() {
        if let Some(claims) = crypto::jwt_verify(&key.seed, token) {
            if let Some(exp) = claims.get("exp").and_then(|v| v.as_i64())
                && exp < now
            {
                return None;
            }
            return Some(claims);
        }
    }
    None
}

/// OIDC Core §3.3.2.11 `at_hash` for EdDSA (Ed25519 uses SHA-512; take left-most 256 bits).
fn compute_at_hash(access_token: &str) -> String {
    let digest = Sha512::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..32])
}

/// Compute `sub` for a client: public (username) or pairwise
/// (`base64url(SHA-256(seed | sector_host | username))`).
fn subject_for_client(app: &App, seed: &str, client_id: &str, username: &str) -> String {
    let cfg_client = app.cfg.clients.iter().find(|c| c.id == client_id);
    let is_pairwise = cfg_client
        .and_then(|c| c.subject_type.as_deref())
        .is_some_and(|t| t.eq_ignore_ascii_case("pairwise"));
    if !is_pairwise {
        return username.to_string();
    }
    let sector = cfg_client
        .and_then(|c| c.redirect_uris.first())
        .and_then(|u| {
            let rest = u.split_once("://").map(|(_, r)| r).unwrap_or(u);
            let authority = rest.split('/').next().unwrap_or(rest);
            let host = authority.split(':').next().unwrap_or(authority);
            (!host.is_empty()).then_some(host)
        })
        .unwrap_or(client_id);
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    h.update(b"|");
    h.update(sector.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(username.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// OIDC Back-Channel Logout 1.0: asynchronously notify every configured client
/// with a `backchannel_logout_uri` by POSTing a signed `logout_token` JWT.
pub fn dispatch_backchannel_logout(app: &App, username: &str) {
    let targets: Vec<(String, String, String)> = app
        .cfg
        .clients
        .iter()
        .filter_map(|c| {
            let uri = c
                .backchannel_logout_uri
                .as_deref()
                .filter(|u| crate::webhooks::is_safe_webhook_url(u).is_ok())?;
            Some((c.id.clone(), uri.to_string(), username.to_string()))
        })
        .collect();
    if targets.is_empty() {
        return;
    }
    let Ok(key) = ensure_jwt_key(&app.store) else {
        return;
    };
    let iss = app.cfg.base_url();
    let now = crate::now();
    let payloads: Vec<(String, String, String)> = targets
        .into_iter()
        .filter_map(|(client_id, uri, uname)| {
            let sub = subject_for_client(app, &key.seed, &client_id, &uname);
            let jti = crypto::hex(&crypto::random_token().ok()?);
            let claims = json!({
                "iss": iss,
                "sub": sub,
                "aud": client_id,
                "iat": now,
                "exp": now + 120,
                "jti": jti,
                "events": {
                    "http://schemas.openid.net/event/backchannel-logout": {}
                }
            });
            let tok = crypto::jwt_sign_with_typ(&key.seed, "logout+jwt", &claims)?;
            Some((client_id, uri, tok))
        })
        .collect();
    if payloads.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(5))
            .build();
        for (client_id, uri, logout_token) in payloads {
            if let Err(e) = agent
                .post(&uri)
                .send_form(&[("logout_token", logout_token.as_str())])
            {
                tracing::warn!(
                    client = %client_id,
                    uri = %uri,
                    error = %e,
                    "backchannel logout delivery failed"
                );
            }
        }
    });
}

fn hash_token(value: &str) -> String {
    crypto::hex(&crypto::token_hash(value.as_bytes()))
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn valid_scope(scope: &str) -> Option<Vec<String>> {
    let scopes: Vec<String> = scope
        .split([' ', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if scopes.is_empty() {
        return Some(vec!["mcp".into()]);
    }
    if scopes
        .iter()
        .all(|s| SUPPORTED_SCOPES.contains(&s.as_str()))
    {
        Some(scopes)
    } else {
        None
    }
}

/// RFC 8252 §7.3: For loopback redirect URIs (`http://127.0.0.1`, `http://localhost`,
/// `http://[::1]`), allow any port to match a registered loopback URI with the same
/// scheme, host, path, and query.
fn strip_loopback_port(uri: &str) -> Option<(String, String)> {
    let rest = uri.strip_prefix("http://")?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket.find(']')?;
        let h = &after_bracket[..end];
        if h != "::1" {
            return None;
        }
        "[::1]"
    } else {
        let h = authority.split(':').next().unwrap_or(authority);
        if h != "127.0.0.1" && !h.eq_ignore_ascii_case("localhost") {
            return None;
        }
        h
    };
    Some((host.to_ascii_lowercase(), path_and_query.to_string()))
}

fn redirect_allowed(client: &Client, uri: &str) -> bool {
    if uri.is_empty() {
        return false;
    }
    if client.redirect_uris.iter().any(|u| u == uri) {
        return true;
    }
    if let Some(req_lp) = strip_loopback_port(uri) {
        return client
            .redirect_uris
            .iter()
            .filter_map(|u| strip_loopback_port(u))
            .any(|reg_lp| reg_lp == req_lp);
    }
    false
}

fn loopback(uri: &str) -> bool {
    crate::config::is_loopback_uri(uri)
}

fn url_decode_form(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex_str, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Extract `Authorization: Basic` credentials (URL-decoded per RFC 6749 §2.3.1),
/// falling back to form fields.
fn client_credentials(
    headers: &HeaderMap,
    form_id: Option<&str>,
    form_secret: Option<&str>,
) -> (Option<String>, Option<String>) {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some((scheme, b64)) = auth.split_once(' ')
        && scheme.eq_ignore_ascii_case("basic")
        && let Ok(raw) = STANDARD.decode(b64.trim())
        && let Ok(s) = String::from_utf8(raw)
        && let Some((id, secret)) = s.split_once(':')
    {
        return (Some(url_decode_form(id)), Some(url_decode_form(secret)));
    }
    (form_id.map(str::to_owned), form_secret.map(str::to_owned))
}

fn request_ip(headers: &HeaderMap, sec: &crate::config::SecurityConfig) -> String {
    let ip = crate::security::client_ip(headers, sec);
    if ip.is_empty() {
        "direct".to_owned()
    } else {
        ip
    }
}

/// Authenticate a client. Returns the client or an HTTP status.
/// `require_secret`: confidential clients must present the right secret;
/// public clients authenticate by id alone.
fn authenticate_client(
    app: &App,
    headers: &HeaderMap,
    form_id: Option<&str>,
    form_secret: Option<&str>,
    require_secret: bool,
) -> Result<Client, Response> {
    let Some(id) = client_credentials(headers, form_id, form_secret).0 else {
        return Err(unauthorized_client("client authentication required"));
    };
    let now = crate::now();
    let key = format!(
        "client:{}:{}",
        id.to_ascii_lowercase(),
        request_ip(headers, &app.cfg.security)
    );
    if let Some(wait) = app
        .store
        .throttle_check(&key, now)
        .map_err(|e| AppError::from(e).into_response())?
    {
        return Err(token_error(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_client",
            &format!("too many failed attempts; retry in {wait} seconds"),
        ));
    }
    let client = match app
        .store
        .find_client(&id)
        .map_err(|e| AppError::from(e).into_response())?
    {
        Some(c) => c,
        None => {
            let _ = app.store.throttle_fail_limit(&key, now, 10, 15, 900);
            return Err(unauthorized_client("unknown client"));
        }
    };
    if client.secret_hash.is_empty() {
        if form_secret.is_some_and(|s| !s.is_empty()) || require_secret {
            let _ = app.store.throttle_fail_limit(&key, now, 10, 15, 900);
            return Err(unauthorized_client("client has no secret configured"));
        }
        return Ok(client);
    }
    let (_, secret) = client_credentials(headers, form_id, form_secret);
    let Some(secret) = secret else {
        let _ = app.store.throttle_fail_limit(&key, now, 10, 15, 900);
        return Err(unauthorized_client("client secret required"));
    };
    if !ct_eq_str(&hash_token(&secret), &client.secret_hash) {
        let _ = app.store.throttle_fail_limit(&key, now, 10, 15, 900);
        return Err(unauthorized_client("bad client secret"));
    }
    let _ = app.store.throttle_clear(&key);
    Ok(client)
}

fn unauthorized_client(msg: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        format!("{{\"error\":\"invalid_client\",\"error_description\":\"{msg}\"}}"),
    )
        .into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Basic"),
    );
    apply_cors(&mut resp);
    resp
}

fn token_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        serde_json::json!({"error": error, "error_description": description}).to_string(),
    )
        .into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    apply_cors(&mut resp);
    resp
}

fn json_response(body: serde_json::Value, status: StatusCode) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    apply_cors(&mut resp);
    resp
}

fn issue_tokens(
    app: &App,
    user_id: Option<i64>,
    client_id: &str,
    scope: &str,
    resource: &str,
    nonce: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let now = crate::now();
    // Access tokens are Ed25519-signed JWTs; the DB row (by SHA-256) revokes them.
    let seed = jwt_seed(&app.store)?;
    let user = match user_id {
        Some(id) => {
            let user = app
                .store
                .find_user_by_id(id)?
                .filter(|u| u.enabled)
                .ok_or_else(|| anyhow::anyhow!("account is disabled or missing"))?;
            Some(user)
        }
        None => None,
    };
    let sub = user
        .as_ref()
        .map(|u| subject_for_client(app, &seed, client_id, &u.username))
        .unwrap_or_else(|| client_id.to_string());
    let aud = if resource.is_empty() {
        client_id.to_string()
    } else {
        resource.to_string()
    };
    let mut claims = json!({
        "iss": app.cfg.base_url(),
        "sub": sub,
        "aud": aud,
        "client_id": client_id,
        "scope": scope,
        "jti": crypto::hex(&crypto::random_token()?),
        "iat": now,
        "exp": now + ACCESS_TTL,
    });
    if !resource.is_empty() {
        claims["resource"] = json!(resource);
    }
    let access = crypto::jwt_sign_with_typ(&seed, "at+jwt", &claims)
        .ok_or_else(|| anyhow::anyhow!("sign access token"))?;
    app.store.put_access_token(
        &hash_token(&access),
        user_id,
        client_id,
        scope,
        resource,
        now,
        ACCESS_TTL,
    )?;
    let mut body = json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
        "scope": scope,
    });
    let scopes: Vec<&str> = scope.split([' ', ',']).filter(|s| !s.is_empty()).collect();
    if scopes.contains(&"openid")
        && let Some(user) = &user
    {
        let mut id_claims = json!({
            "iss": app.cfg.base_url(),
            "sub": sub,
            "aud": client_id,
            "iat": now,
            "auth_time": now,
            "exp": now + ACCESS_TTL,
            "at_hash": compute_at_hash(&access),
        });
        if let Some(nonce) = nonce.filter(|n| !n.is_empty()) {
            id_claims["nonce"] = json!(nonce);
        }
        if scopes.contains(&"email") && !user.email.is_empty() {
            id_claims["email"] = json!(user.email);
        }
        if scopes.contains(&"profile") && !user.display_name.is_empty() {
            id_claims["name"] = json!(user.display_name);
        }
        if scopes.contains(&"groups") {
            let groups = app.store.list_groups_for_username(&user.username)?;
            id_claims["groups"] = json!(groups);
        }
        let id_token =
            crypto::jwt_sign(&seed, &id_claims).ok_or_else(|| anyhow::anyhow!("sign id token"))?;
        body["id_token"] = json!(id_token);
    }
    if let Some(user_id) = user_id {
        let refresh = crypto::hex(&crypto::random_token()?);
        app.store.put_refresh_token(
            &hash_token(&refresh),
            user_id,
            client_id,
            scope,
            resource,
            now,
            REFRESH_TTL,
        )?;
        body["refresh_token"] = json!(refresh);
    }
    Ok(body)
}

// ---- /authorize ----

#[derive(Deserialize, Serialize)]
pub struct AuthorizeQuery {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
    pub nonce: Option<String>,
    pub request_uri: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<i64>,
}

struct AuthorizeRequest {
    client: Client,
    redirect_uri: String,
    scope: Vec<String>,
    state: String,
    challenge: String,
    resource: String,
    nonce: String,
    prompt_none: bool,
    prompt_login: bool,
    prompt_consent: bool,
    max_age: Option<i64>,
}

fn append_query(uri: &str, query: &str) -> String {
    format!("{uri}{}{query}", if uri.contains('?') { "&" } else { "?" })
}

fn authorize_error_redirect(
    issuer: &str,
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
) -> Response {
    let mut query = format!(
        "error={}&iss={}",
        percent_encode(error),
        percent_encode(issuer)
    );
    if let Some(state) = state
        .filter(|s| !s.is_empty() && s.len() <= 512 && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
    {
        query.push_str("&state=");
        query.push_str(&percent_encode(state));
    }
    Redirect::to(append_query(redirect_uri, &query).as_str()).into_response()
}

fn parse_prompt(prompt: Option<&str>) -> Option<(bool, bool, bool)> {
    let mut none = false;
    let mut login = false;
    let mut consent = false;
    if let Some(p) = prompt {
        for tok in p.split_whitespace() {
            match tok {
                "none" => none = true,
                "login" => login = true,
                "consent" => consent = true,
                _ => return None,
            }
        }
    }
    if none && (login || consent) {
        return None;
    }
    Some((none, login, consent))
}

fn parse_authorize(app: &App, q: &AuthorizeQuery) -> Result<AuthorizeRequest, Response> {
    let issuer = app.cfg.base_url();
    let Some(client_id) = q.client_id.as_deref().filter(|s| !s.is_empty()) else {
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "Missing client_id.".into(),
        ));
    };
    let client = app
        .store
        .find_client(client_id)
        .map_err(|e| AppError::from(e).into_response())?
        .ok_or_else(|| {
            message_page(
                StatusCode::BAD_REQUEST,
                "Authorize",
                "Unknown application.".into(),
            )
        })?;
    let Some(redirect_uri) = q.redirect_uri.as_deref().map(str::to_owned) else {
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "Missing redirect_uri.".into(),
        ));
    };
    if !redirect_allowed(&client, &redirect_uri) {
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "redirect_uri is not registered for this application.".into(),
        ));
    }
    if q.response_type.as_deref() != Some("code") {
        return Err(authorize_error_redirect(
            issuer,
            &redirect_uri,
            q.state.as_deref(),
            "unsupported_response_type",
        ));
    }
    let Some(scope) = valid_scope(q.scope.as_deref().unwrap_or("")) else {
        return Err(authorize_error_redirect(
            issuer,
            &redirect_uri,
            q.state.as_deref(),
            "invalid_scope",
        ));
    };
    let allowed = scope.iter().all(|s| client.scopes.contains(s));
    if !allowed {
        return Err(authorize_error_redirect(
            issuer,
            &redirect_uri,
            q.state.as_deref(),
            "invalid_scope",
        ));
    }
    let Some(challenge) = q.code_challenge.as_deref().map(str::to_owned) else {
        return Err(authorize_error_redirect(
            issuer,
            &redirect_uri,
            q.state.as_deref(),
            "invalid_request",
        ));
    };
    if q.code_challenge_method.as_deref() != Some("S256")
        || challenge.len() != CHALLENGE_LEN
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(authorize_error_redirect(
            issuer,
            &redirect_uri,
            q.state.as_deref(),
            "invalid_request",
        ));
    }
    let Some((prompt_none, prompt_login, prompt_consent)) = parse_prompt(q.prompt.as_deref())
    else {
        return Err(authorize_error_redirect(
            issuer,
            &redirect_uri,
            q.state.as_deref(),
            "invalid_request",
        ));
    };
    if q.max_age.is_some_and(|m| m < 0) {
        return Err(authorize_error_redirect(
            issuer,
            &redirect_uri,
            q.state.as_deref(),
            "invalid_request",
        ));
    }
    Ok(AuthorizeRequest {
        client,
        redirect_uri,
        scope,
        state: q.state.clone().unwrap_or_default(),
        challenge,
        resource: q.resource.clone().unwrap_or_default(),
        nonce: q.nonce.clone().unwrap_or_default(),
        prompt_none,
        prompt_login,
        prompt_consent,
        max_age: q.max_age,
    })
}

fn redirect_with_code(
    app: &App,
    req: &AuthorizeRequest,
    user_id: i64,
    error: Option<&str>,
) -> Result<Response, AppError> {
    let mut url = if let Some(err) = error {
        append_query(&req.redirect_uri, &format!("error={}", percent_encode(err)))
    } else {
        let code = crypto::hex(&crypto::random_token()?);
        app.store.create_code(
            &hash_token(&code),
            user_id,
            &req.client.id,
            &req.redirect_uri,
            &req.scope.join(" "),
            &req.challenge,
            &req.resource,
            &req.nonce,
            crate::now(),
        )?;
        append_query(
            &req.redirect_uri,
            &format!("code={}", percent_encode(&code)),
        )
    };
    if !req.state.is_empty() {
        url.push_str("&state=");
        url.push_str(&percent_encode(&req.state));
    }
    // RFC 9207: Authorization Server Issuer Identification.
    url.push_str("&iss=");
    url.push_str(&percent_encode(app.cfg.base_url()));
    Ok(Redirect::to(url.as_str()).into_response())
}

/// Rebuild a `/authorize?...` return URL without `prompt=login` so re-auth
/// doesn't loop after the user signs in again.
fn authorize_return_url(req: &AuthorizeRequest) -> String {
    let mut parts = vec![
        format!("client_id={}", percent_encode(&req.client.id)),
        format!("redirect_uri={}", percent_encode(&req.redirect_uri)),
        "response_type=code".to_string(),
        format!("scope={}", percent_encode(&req.scope.join(" "))),
        format!("code_challenge={}", percent_encode(&req.challenge)),
        "code_challenge_method=S256".to_string(),
    ];
    if !req.state.is_empty() {
        parts.push(format!("state={}", percent_encode(&req.state)));
    }
    if !req.resource.is_empty() {
        parts.push(format!("resource={}", percent_encode(&req.resource)));
    }
    if !req.nonce.is_empty() {
        parts.push(format!("nonce={}", percent_encode(&req.nonce)));
    }
    if req.prompt_consent {
        parts.push("prompt=consent".to_string());
    }
    if let Some(max_age) = req.max_age {
        parts.push(format!("max_age={max_age}"));
    }
    format!("/authorize?{}", parts.join("&"))
}

// ---- /par (RFC 9126 Pushed Authorization Requests) ----

#[derive(Deserialize)]
pub struct ParForm {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
    pub nonce: Option<String>,
    pub request_uri: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<i64>,
}

pub async fn par(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<ParForm>,
) -> Result<Response, AppError> {
    let client = match authenticate_client(
        &app,
        &headers,
        f.client_id.as_deref(),
        f.client_secret.as_deref(),
        false,
    ) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    if f.request_uri.as_deref().is_some_and(|s| !s.is_empty()) {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "request_uri is not allowed in a pushed authorization request",
        ));
    }
    let Some(redirect_uri) = f.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is required",
        ));
    };
    if !redirect_allowed(&client, redirect_uri) {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not registered for this client",
        ));
    }
    if f.response_type.as_deref() != Some("code") {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "response_type must be code",
        ));
    }
    let Some(scope) = valid_scope(f.scope.as_deref().unwrap_or("")) else {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "unsupported scope",
        ));
    };
    if !scope.iter().all(|s| client.scopes.contains(s)) {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope exceeds what this client may request",
        ));
    }
    let Some(challenge) = f.code_challenge.as_deref() else {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code_challenge is required",
        ));
    };
    if f.code_challenge_method.as_deref() != Some("S256")
        || challenge.len() != CHALLENGE_LEN
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid PKCE code_challenge or code_challenge_method",
        ));
    }
    if parse_prompt(f.prompt.as_deref()).is_none() || f.max_age.is_some_and(|m| m < 0) {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid prompt or max_age",
        ));
    }
    let payload = AuthorizeQuery {
        client_id: Some(client.id.clone()),
        redirect_uri: Some(redirect_uri.to_string()),
        response_type: Some("code".into()),
        scope: Some(scope.join(" ")),
        state: f.state,
        code_challenge: Some(challenge.to_string()),
        code_challenge_method: Some("S256".into()),
        resource: f.resource,
        nonce: f.nonce,
        request_uri: None,
        prompt: f.prompt,
        max_age: f.max_age,
    };
    let serialized =
        serde_json::to_string(&payload).map_err(|e| AppError::from(anyhow::Error::from(e)))?;
    let request_uri = format!(
        "urn:ietf:params:oauth:request_uri:{}",
        crypto::hex(&crypto::random_token()?)
    );
    app.store
        .put_pushed_request(&request_uri, &client.id, &serialized, crate::now(), PAR_TTL)?;
    Ok(json_response(
        json!({ "request_uri": request_uri, "expires_in": PAR_TTL }),
        StatusCode::CREATED,
    ))
}

pub async fn authorize_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    OriginalUri(uri): OriginalUri,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Response, AppError> {
    let resolved = if let Some(request_uri) = q.request_uri.as_deref().filter(|s| !s.is_empty()) {
        let Some(client_id) = q.client_id.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(message_page(
                StatusCode::BAD_REQUEST,
                "Authorize",
                "Missing client_id for request_uri.".into(),
            ));
        };
        let Some(payload) =
            app.store
                .consume_pushed_request(request_uri, client_id, crate::now())?
        else {
            return Ok(message_page(
                StatusCode::BAD_REQUEST,
                "Authorize",
                "Invalid or expired request_uri.".into(),
            ));
        };
        serde_json::from_str::<AuthorizeQuery>(&payload)
            .map_err(|e| AppError::from(anyhow::Error::from(e)))?
    } else {
        q
    };
    let req = match parse_authorize(&app, &resolved) {
        Ok(r) => r,
        Err(resp) => return Ok(resp),
    };
    let session = current_session(&app, &jar).await?;
    let now = crate::now();
    let max_age_exceeded = session
        .as_ref()
        .zip(req.max_age)
        .is_some_and(|((u, _), max_age)| now.saturating_sub(u.created_at) > max_age);

    if req.prompt_none {
        let Some((user, _)) = session else {
            return Ok(authorize_error_redirect(
                app.cfg.base_url(),
                &req.redirect_uri,
                (!req.state.is_empty()).then_some(req.state.as_str()),
                "login_required",
            ));
        };
        if max_age_exceeded {
            return Ok(authorize_error_redirect(
                app.cfg.base_url(),
                &req.redirect_uri,
                (!req.state.is_empty()).then_some(req.state.as_str()),
                "login_required",
            ));
        }
        if !app
            .store
            .consent_granted(user.id, &req.client.id, &req.scope)?
        {
            return Ok(authorize_error_redirect(
                app.cfg.base_url(),
                &req.redirect_uri,
                (!req.state.is_empty()).then_some(req.state.as_str()),
                "consent_required",
            ));
        }
        return redirect_with_code(&app, &req, user.id, None);
    }

    if req.prompt_login || max_age_exceeded {
        let rd = authorize_return_url(&req);
        return Ok(
            Redirect::to(format!("/login?reauth=1&rd={}", percent_encode(&rd)).as_str())
                .into_response(),
        );
    }

    let Some((user, token_hash)) = session else {
        // Keep the return target relative to the portal so it survives strict
        // cookie_domain / single-host rules. If this came from a single-use
        // PAR request_uri, reconstruct the expanded /authorize query so it
        // works after login.
        let here = if uri.query().is_some_and(|qs| qs.contains("request_uri=")) {
            authorize_return_url(&req)
        } else {
            uri.path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_else(|| "/authorize".to_string())
        };
        return Ok(
            Redirect::to(format!("/login?rd={}", percent_encode(&here)).as_str()).into_response(),
        );
    };
    if !req.prompt_consent
        && app
            .store
            .consent_granted(user.id, &req.client.id, &req.scope)?
    {
        return redirect_with_code(&app, &req, user.id, None);
    }
    let csrf = app.store.session_csrf(&token_hash)?;
    let scopes: Vec<ScopeView> = req
        .scope
        .iter()
        .map(|s| ScopeView {
            name: s.as_str(),
            desc: scope_description(s),
        })
        .collect();
    page(
        ConsentTpl {
            client_name: &req.client.name,
            scopes: &scopes,
            csrf: &csrf,
            client_id: &req.client.id,
            redirect_uri: &percent_encode(&req.redirect_uri),
            scope: &percent_encode(&req.scope.join(" ")),
            state: &percent_encode(&req.state),
            challenge: &percent_encode(&req.challenge),
            method: "S256",
            nonce: &percent_encode(&req.nonce),
            resource: &percent_encode(&req.resource),
        },
        StatusCode::OK,
    )
}

fn scope_description(scope: &str) -> &'static str {
    match scope {
        "openid" => "Confirm who you are",
        "profile" => "See your name",
        "email" => "See your email address",
        "groups" => "See your group memberships",
        "offline_access" => "Stay signed in (refresh tokens)",
        "mcp" => "Access MCP servers on your behalf",
        _ => "Access",
    }
}

#[derive(Deserialize)]
pub struct AuthorizeForm {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
    pub nonce: Option<String>,
    pub decision: String,
    pub csrf: String,
}

pub async fn authorize_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<AuthorizeForm>,
) -> Result<Response, AppError> {
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    if !ct_eq_str(f.csrf.trim(), &csrf) {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let q = AuthorizeQuery {
        client_id: Some(f.client_id.clone()),
        redirect_uri: Some(f.redirect_uri.clone()),
        response_type: Some("code".into()),
        scope: Some(f.scope.clone()),
        state: f.state.clone(),
        code_challenge: Some(f.code_challenge.clone()),
        code_challenge_method: Some(
            f.code_challenge_method
                .clone()
                .unwrap_or_else(|| "S256".into()),
        ),
        resource: f.resource.clone(),
        nonce: f.nonce.clone(),
        request_uri: None,
        prompt: None,
        max_age: None,
    };
    let req = match parse_authorize(&app, &q) {
        Ok(r) => r,
        Err(resp) => return Ok(resp),
    };
    if f.decision != "allow" {
        return redirect_with_code(&app, &req, user.id, Some("access_denied"));
    }
    app.store
        .grant_consent(user.id, &req.client.id, &req.scope)?;
    redirect_with_code(&app, &req, user.id, None)
}

// ---- /token ----

#[derive(Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub device_code: Option<String>,
}

pub async fn token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<TokenForm>,
) -> Result<Response, AppError> {
    let client = match authenticate_client(
        &app,
        &headers,
        f.client_id.as_deref(),
        f.client_secret.as_deref(),
        false,
    ) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    match f.grant_type.as_deref().unwrap_or("") {
        "authorization_code" => {
            let (Some(code), Some(redirect_uri)) = (f.code.as_deref(), f.redirect_uri.as_deref())
            else {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and redirect_uri are required",
                ));
            };
            let Some(grant) = app.store.consume_code(&hash_token(code), crate::now())? else {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code is invalid or expired",
                ));
            };
            if grant.client_id != client.id || grant.redirect_uri != redirect_uri {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code does not belong to this client",
                ));
            }
            let Some(verifier) = f.code_verifier.as_deref().filter(|v| !v.is_empty()) else {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE code_verifier is required",
                ));
            };
            if !(43..=128).contains(&verifier.len())
                || !verifier
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
            {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE code_verifier is malformed",
                ));
            }
            if !ct_eq_str(&pkce_challenge(verifier), &grant.code_challenge) {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                ));
            }
            match app.store.find_user_by_id(grant.user_id)? {
                Some(u) if u.enabled => {}
                _ => {
                    return Ok(token_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "account is disabled or missing",
                    ));
                }
            }
            let body = issue_tokens(
                &app,
                Some(grant.user_id),
                &client.id,
                &grant.scope,
                &grant.resource,
                Some(&grant.nonce),
            )?;
            app.store
                .audit("oauth_token_issued", &client.id, "", "authorization_code")?;
            Ok(json_response(body, StatusCode::OK))
        }
        "refresh_token" => {
            let Some(refresh) = f.refresh_token.as_deref() else {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                ));
            };
            // Validate an optional scope narrowing before consuming the token,
            // so a bad scope request cannot burn a valid refresh token.
            let narrowed_scope = if let Some((original_scope, _)) = app
                .store
                .refresh_token_info(&hash_token(refresh), &client.id)?
            {
                match f.scope.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(requested) => {
                        let Some(narrowed) = valid_scope(requested) else {
                            return Ok(token_error(
                                StatusCode::BAD_REQUEST,
                                "invalid_scope",
                                "unsupported scope",
                            ));
                        };
                        let original: Vec<&str> = original_scope
                            .split([' ', ','])
                            .filter(|s| !s.is_empty())
                            .collect();
                        if narrowed.iter().any(|s| !original.contains(&s.as_str())) {
                            return Ok(token_error(
                                StatusCode::BAD_REQUEST,
                                "invalid_scope",
                                "refresh cannot broaden the original scope",
                            ));
                        }
                        Some(narrowed.join(" "))
                    }
                    None => None,
                }
            } else {
                None
            };
            match app
                .store
                .use_refresh_token(&hash_token(refresh), crate::now(), &client.id)?
            {
                RefreshOutcome::Valid(data) if data.client_id == client.id => {
                    let enabled = app
                        .store
                        .find_user_by_id(data.user_id)?
                        .map(|u| u.enabled)
                        .unwrap_or(false);
                    if !enabled {
                        let _ = app.store.revoke_all_user_tokens(data.user_id);
                        return Ok(token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "account is disabled or missing",
                        ));
                    }
                    let scope = narrowed_scope.unwrap_or_else(|| data.scope.clone());
                    let body = issue_tokens(
                        &app,
                        Some(data.user_id),
                        &client.id,
                        &scope,
                        &data.resource,
                        None,
                    )?;
                    Ok(json_response(body, StatusCode::OK))
                }
                RefreshOutcome::Reused => {
                    tracing::warn!(client = %client.id, "refresh token reuse detected; tokens revoked");
                    app.store
                        .audit("oauth_refresh_reuse", &client.id, "", "tokens revoked")?;
                    Ok(token_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh token reuse detected",
                    ))
                }
                _ => Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token is invalid",
                )),
            }
        }
        "client_credentials" => {
            if client.secret_hash.is_empty() || !client.allow_client_credentials {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "unauthorized_client",
                    "client_credentials is not allowed for this client",
                ));
            }
            let scope = valid_scope(f.scope.as_deref().unwrap_or(""));
            let Some(scope) = scope else {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "unsupported scope",
                ));
            };
            if scope.iter().any(|s| !client.scopes.contains(s)) {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "scope exceeds what this client may request",
                ));
            }
            let body = issue_tokens(
                &app,
                None,
                &client.id,
                &scope.join(" "),
                f.resource.as_deref().unwrap_or(""),
                None,
            )?;
            Ok(json_response(body, StatusCode::OK))
        }
        "urn:ietf:params:oauth:grant-type:device_code" => {
            let Some(dc) = f.device_code.as_deref().filter(|s| !s.is_empty()) else {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "device_code is required",
                ));
            };
            let key = format!("dc:{}", hash_token(dc));
            let Some(raw) = app.store.kv_get(&key)? else {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "expired_token",
                    "device_code is invalid or expired",
                ));
            };
            let mut rec: DeviceAuthRecord = serde_json::from_str(&raw)
                .map_err(|e| AppError::from(anyhow::anyhow!("corrupt device record: {e}")))?;
            if rec.client_id != client.id {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "device_code does not belong to this client",
                ));
            }
            let now = crate::now();
            if now >= rec.expires_at {
                app.store.kv_set(&key, "")?;
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "expired_token",
                    "device_code has expired",
                ));
            }
            match rec.status.as_str() {
                "pending" => {
                    if rec.last_polled > 0 && now < rec.last_polled + 5 {
                        return Ok(token_error(
                            StatusCode::BAD_REQUEST,
                            "slow_down",
                            "polling too frequently",
                        ));
                    }
                    rec.last_polled = now;
                    app.store
                        .kv_set(&key, &serde_json::to_string(&rec).unwrap_or_default())?;
                    Ok(token_error(
                        StatusCode::BAD_REQUEST,
                        "authorization_pending",
                        "the user has not yet approved this device",
                    ))
                }
                "denied" => {
                    app.store.kv_set(&key, "")?;
                    Ok(token_error(
                        StatusCode::BAD_REQUEST,
                        "access_denied",
                        "the user denied the device authorization request",
                    ))
                }
                "approved" => {
                    app.store.kv_set(&key, "")?;
                    let Some(uid) = rec.user_id else {
                        return Ok(token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "device approval missing user",
                        ));
                    };
                    match app.store.find_user_by_id(uid)? {
                        Some(u) if u.enabled => {}
                        _ => {
                            return Ok(token_error(
                                StatusCode::BAD_REQUEST,
                                "invalid_grant",
                                "account is disabled or missing",
                            ));
                        }
                    }
                    let body =
                        issue_tokens(&app, Some(uid), &client.id, &rec.scope, &rec.resource, None)?;
                    app.store
                        .audit("oauth_device_token_issued", &client.id, "", "device_code")?;
                    Ok(json_response(body, StatusCode::OK))
                }
                _ => Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "expired_token",
                    "device_code is invalid",
                )),
            }
        }
        _ => Ok(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be authorization_code, refresh_token, client_credentials or urn:ietf:params:oauth:grant-type:device_code",
        )),
    }
}

// ---- /introspect (RFC 7662) ----

#[derive(Deserialize)]
pub struct IntrospectForm {
    pub token: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub async fn introspect(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<IntrospectForm>,
) -> Result<Response, AppError> {
    let client = match authenticate_client(
        &app,
        &headers,
        f.client_id.as_deref(),
        f.client_secret.as_deref(),
        true,
    ) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    if !client.allow_introspect {
        return Ok(unauthorized_client("client may not introspect"));
    }
    let Some(token) = f.token.as_deref().filter(|t| !t.is_empty()) else {
        return Ok(json_response(json!({"active": false}), StatusCode::OK));
    };
    // JWTs must carry a valid EdDSA signature (the seed rotates → old JWTs die).
    let is_jwt = token.matches('.').count() == 2;
    if is_jwt && !jwt_verify_any(&app.store, token)? {
        return Ok(json_response(json!({"active": false}), StatusCode::OK));
    }
    let Some(info) = app
        .store
        .find_access_token(&hash_token(token), crate::now())?
    else {
        return Ok(json_response(json!({"active": false}), StatusCode::OK));
    };
    // Tokens die with their user.
    if let Some(user_id) = info.user_id {
        let enabled = app
            .store
            .find_user_by_id(user_id)?
            .map(|u| u.enabled)
            .unwrap_or(false);
        if !enabled {
            return Ok(json_response(json!({"active": false}), StatusCode::OK));
        }
    }
    let mut body = json!({
        "active": true,
        "client_id": info.client_id,
        "scope": info.scope,
        "exp": info.expires_at,
        "token_type": "Bearer",
    });
    if let Some(name) = info.username {
        let sub = jwt_seed(&app.store)
            .map(|seed| subject_for_client(&app, &seed, &info.client_id, &name))
            .unwrap_or_else(|_| name.clone());
        body["sub"] = json!(sub);
        body["username"] = json!(name);
    } else {
        body["sub"] = json!(info.client_id);
    }
    if !info.resource.is_empty() {
        body["resource"] = json!(info.resource);
    }
    Ok(json_response(body, StatusCode::OK))
}

// ---- /revoke (RFC 7009) ----

#[derive(Deserialize)]
pub struct RevokeForm {
    pub token: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub async fn revoke(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<RevokeForm>,
) -> Result<Response, AppError> {
    let client = match authenticate_client(
        &app,
        &headers,
        f.client_id.as_deref(),
        f.client_secret.as_deref(),
        false,
    ) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    if let Some(token) = f.token.as_deref().filter(|t| !t.is_empty()) {
        app.store
            .revoke_token_for_client(&hash_token(token), &client.id)?;
    }
    Ok((StatusCode::OK, "").into_response())
}

// ---- /userinfo (OIDC) ----

fn bearer_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        serde_json::json!({"error": error, "error_description": description}).to_string(),
    )
        .into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_str(&format!("Bearer error=\"{error}\""))
            .unwrap_or_else(|_| header::HeaderValue::from_static("Bearer")),
    );
    resp
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let value = value.trim();
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// OIDC userinfo: validates the same Bearer access token issued by /token.
pub async fn userinfo(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let Some(token) = bearer_token(&headers) else {
        return Ok(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "Bearer access token required",
        ));
    };
    // Access tokens are signed JWTs; reject tampered ones before the DB lookup.
    let is_jwt = token.matches('.').count() == 2;
    if is_jwt && !jwt_verify_any(&app.store, token)? {
        return Ok(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "token signature is invalid",
        ));
    }
    let Some(info) = app
        .store
        .find_access_token(&hash_token(token), crate::now())?
    else {
        return Ok(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "token is inactive or expired",
        ));
    };
    let Some(user_id) = info.user_id else {
        return Ok(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "token does not identify a user",
        ));
    };
    let Some(user) = app.store.find_user_by_id(user_id)? else {
        return Ok(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "account no longer exists",
        ));
    };
    if !user.enabled {
        return Ok(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "account is disabled",
        ));
    }
    let scopes: Vec<&str> = info
        .scope
        .split([' ', ','])
        .filter(|s| !s.is_empty())
        .collect();
    if !scopes.contains(&"openid") {
        return Ok(bearer_error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "openid scope is required",
        ));
    }
    let sub = jwt_seed(&app.store)
        .map(|seed| subject_for_client(&app, &seed, &info.client_id, &user.username))
        .unwrap_or_else(|_| user.username.clone());
    let mut body = json!({ "sub": sub });
    if scopes.contains(&"profile") && !user.display_name.is_empty() {
        body["name"] = json!(user.display_name);
    }
    if scopes.contains(&"email") && !user.email.is_empty() {
        body["email"] = json!(user.email);
    }
    if scopes.contains(&"groups") {
        let groups = app.store.list_groups_for_username(&user.username)?;
        body["groups"] = json!(groups);
    }
    Ok(json_response(body, StatusCode::OK))
}

// ---- /register (RFC 7591 dynamic client registration) ----

#[derive(Deserialize)]
pub struct RegisterForm {
    pub redirect_uris: Option<Vec<String>>,
    pub client_name: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub scope: Option<String>,
}

pub async fn register(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(f): Json<RegisterForm>,
) -> Result<Response, AppError> {
    if !app.cfg.dcr_enabled() {
        return Ok(token_error(
            StatusCode::NOT_FOUND,
            "invalid_request",
            "dynamic registration is disabled",
        ));
    }
    let ip = request_ip(&headers, &app.cfg.security);
    let now = crate::now();
    let dcr_key = (ip != "direct").then(|| format!("dcr:{ip}"));
    if let Some(key) = &dcr_key {
        if let Some(wait) = app.store.throttle_check(key, now)? {
            return Ok(token_error(
                StatusCode::TOO_MANY_REQUESTS,
                "invalid_request",
                &format!("too many registrations; retry in {wait} seconds"),
            ));
        }
        let _ = app.store.throttle_fail_limit(key, now, 20, 60, 3600);
    }
    let Some(uris) = f.redirect_uris.clone().filter(|u| !u.is_empty()) else {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris is required",
        ));
    };
    if uris.len() > 16 {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "too many redirect_uris",
        ));
    }
    for uri in &uris {
        let https = uri.starts_with("https://");
        if !https && !loopback(uri) {
            return Ok(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uris must be https or loopback http",
            ));
        }
        if uri.contains('#') || uri.chars().any(char::is_control) {
            return Ok(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uri must not contain a fragment or control characters",
            ));
        }
    }
    let scopes = match f.scope.as_deref() {
        Some(s) if !s.trim().is_empty() => match valid_scope(s) {
            Some(scopes) => scopes,
            None => {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "unsupported scope",
                ));
            }
        },
        _ => vec!["mcp".into()],
    };
    let public = matches!(f.token_endpoint_auth_method.as_deref(), None | Some("none"));
    let client_id = format!("gk-{}", &crypto::hex(&crypto::random_token()?)[..16]);
    let secret = if public {
        None
    } else {
        Some(crypto::hex(&crypto::random_token()?))
    };
    let name: String = f
        .client_name
        .as_deref()
        .map(|n| n.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "Unnamed application".into());
    let mut name = name;
    if name.chars().count() > 80 {
        name = name.chars().take(80).collect();
    }
    let auth_method = if public {
        "none"
    } else if f.token_endpoint_auth_method.as_deref() == Some("client_secret_post") {
        "client_secret_post"
    } else {
        "client_secret_basic"
    };
    let client = Client {
        id: client_id.clone(),
        name: name.clone(),
        secret_hash: secret.as_deref().map(hash_token).unwrap_or_default(),
        redirect_uris: uris.clone(),
        scopes: scopes.clone(),
        allow_client_credentials: false,
        allow_introspect: false,
        source: "dcr".into(),
    };
    app.store.upsert_client(&client)?;
    let rat = crypto::hex(&crypto::random_token()?);
    app.store
        .kv_set(&format!("dcr_rat:{client_id}"), &hash_token(&rat))?;
    app.store
        .audit("oauth_client_registered", &client.id, "", &client.name)?;
    let mut body = json!({
        "client_id": client_id,
        "client_id_issued_at": crate::now(),
        "client_name": client.name,
        "redirect_uris": uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": scopes.join(" "),
        "token_endpoint_auth_method": auth_method,
        "registration_access_token": rat,
        "registration_client_uri": format!("{}/register/{client_id}", app.cfg.base_url()),
    });
    if let Some(secret) = secret {
        body["client_secret"] = json!(secret);
    }
    Ok(json_response(body, StatusCode::CREATED))
}

// ---- RFC 7592 dynamic client management (registration_access_token Bearer auth) ----

fn dcr_client_auth(app: &App, headers: &HeaderMap, id: &str) -> Result<Client, Response> {
    let Some(bearer) = bearer_token(headers) else {
        return Err(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "registration_access_token required",
        ));
    };
    let client = app
        .store
        .find_client(id)
        .map_err(|e| AppError::from(e).into_response())?
        .ok_or_else(|| {
            bearer_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "invalid registration access token",
            )
        })?;
    if client.source != "dcr" {
        return Err(bearer_error(
            StatusCode::FORBIDDEN,
            "invalid_client",
            "only dynamically registered clients can be managed via RFC 7592",
        ));
    }
    let stored_hash = app
        .store
        .kv_get(&format!("dcr_rat:{id}"))
        .map_err(|e| AppError::from(e).into_response())?
        .filter(|h| !h.is_empty());
    let Some(stored_hash) = stored_hash else {
        return Err(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "registration access token is not valid",
        ));
    };
    if !ct_eq_str(&hash_token(bearer), &stored_hash) {
        return Err(bearer_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid registration access token",
        ));
    }
    Ok(client)
}

fn dcr_metadata(client: &Client) -> serde_json::Value {
    json!({
        "client_id": client.id,
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": client.scopes.join(" "),
        "token_endpoint_auth_method": if client.secret_hash.is_empty() { "none" } else { "client_secret_basic" },
    })
}

pub async fn dcr_get(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let client = match dcr_client_auth(&app, &headers, &id) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    Ok(json_response(dcr_metadata(&client), StatusCode::OK))
}

pub async fn dcr_put(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(f): Json<RegisterForm>,
) -> Result<Response, AppError> {
    let mut client = match dcr_client_auth(&app, &headers, &id) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    if let Some(uris) = f.redirect_uris {
        if uris.is_empty() || uris.len() > 16 {
            return Ok(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uris must contain 1-16 entries",
            ));
        }
        for uri in &uris {
            if !uri.starts_with("https://") && !loopback(uri) {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_redirect_uri",
                    "redirect_uris must be https or loopback http",
                ));
            }
            if uri.contains('#') || uri.chars().any(char::is_control) {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_redirect_uri",
                    "redirect_uri is malformed",
                ));
            }
        }
        client.redirect_uris = uris;
    }
    if let Some(scope) = f.scope.as_deref().filter(|s| !s.trim().is_empty()) {
        let Some(scopes) = valid_scope(scope) else {
            return Ok(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                "unsupported scope",
            ));
        };
        client.scopes = scopes;
    }
    if let Some(name) = f.client_name {
        let name: String = name.chars().filter(|c| !c.is_control()).collect();
        let name = name.trim();
        if !name.is_empty() {
            client.name = name.chars().take(80).collect();
        }
    }
    app.store.upsert_client(&client)?;
    app.store
        .audit("oauth_client_updated", &client.id, "", &client.name)?;
    Ok(json_response(dcr_metadata(&client), StatusCode::OK))
}

pub async fn dcr_delete(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let client = match dcr_client_auth(&app, &headers, &id) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    app.store.delete_client(&client.id)?;
    let _ = app.store.kv_set(&format!("dcr_rat:{}", client.id), "");
    let _ = app.store.revoke_all_client_tokens(&client.id);
    app.store
        .audit("oauth_client_deleted", &client.id, "", &client.name)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- RFC 8628 Device Authorization Grant ----

const DEVICE_CODE_TTL: i64 = 600;

#[derive(Serialize, Deserialize)]
struct DeviceAuthRecord {
    client_id: String,
    scope: String,
    resource: String,
    user_code: String,
    expires_at: i64,
    status: String, // "pending" | "approved" | "denied"
    user_id: Option<i64>,
    last_polled: i64,
}

#[derive(Deserialize)]
pub struct DeviceAuthForm {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
}

fn format_user_code(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    let mut s = String::with_capacity(9);
    for (i, b) in bytes.iter().take(8).enumerate() {
        if i == 4 {
            s.push('-');
        }
        s.push(ALPHABET[(*b as usize) % ALPHABET.len()] as char);
    }
    s
}

fn normalize_user_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub async fn device_authorization(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(f): Form<DeviceAuthForm>,
) -> Result<Response, AppError> {
    let client = match authenticate_client(
        &app,
        &headers,
        f.client_id.as_deref(),
        f.client_secret.as_deref(),
        false,
    ) {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    let Some(scopes) = valid_scope(f.scope.as_deref().unwrap_or("")) else {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "unsupported scope",
        ));
    };
    if scopes.iter().any(|s| !client.scopes.contains(s)) {
        return Ok(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "scope exceeds what this client may request",
        ));
    }
    let raw_dc = crypto::hex(&crypto::random_token()?);
    let user_code = format_user_code(&crypto::random_token()?);
    let dc_hash = hash_token(&raw_dc);
    let now = crate::now();
    let rec = DeviceAuthRecord {
        client_id: client.id.clone(),
        scope: scopes.join(" "),
        resource: f.resource.unwrap_or_default(),
        user_code: user_code.clone(),
        expires_at: now + DEVICE_CODE_TTL,
        status: "pending".into(),
        user_id: None,
        last_polled: 0,
    };
    let serialized = serde_json::to_string(&rec)
        .map_err(|e| AppError::from(anyhow::anyhow!("serialize device code: {e}")))?;
    app.store.kv_set(&format!("dc:{dc_hash}"), &serialized)?;
    app.store
        .kv_set(&format!("du:{}", normalize_user_code(&user_code)), &dc_hash)?;
    let base = app.cfg.base_url();
    let body = json!({
        "device_code": raw_dc,
        "user_code": user_code,
        "verification_uri": format!("{base}/device"),
        "verification_uri_complete": format!("{base}/device?user_code={user_code}"),
        "expires_in": DEVICE_CODE_TTL,
        "interval": 5,
    });
    Ok(json_response(body, StatusCode::OK))
}

#[derive(Deserialize)]
pub struct DeviceQuery {
    pub user_code: Option<String>,
}

pub async fn device_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Query(q): Query<DeviceQuery>,
) -> Result<Response, AppError> {
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        let mut target = "/device".to_string();
        if let Some(uc) = q.user_code.as_deref().filter(|s| !s.is_empty()) {
            target.push_str(&format!("?user_code={}", percent_encode(uc)));
        }
        return Ok(Redirect::to(&format!("/login?rd={}", percent_encode(&target))).into_response());
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    page(
        crate::templates::DeviceTpl {
            username: &user.username,
            csrf: &csrf,
            user_code: q.user_code.as_deref().unwrap_or(""),
            error: "",
            message: "",
        },
        StatusCode::OK,
    )
}

#[derive(Deserialize)]
pub struct DeviceVerifyForm {
    pub csrf: String,
    pub user_code: String,
    pub decision: Option<String>,
}

pub async fn device_post(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    Form(f): Form<DeviceVerifyForm>,
) -> Result<Response, AppError> {
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        return Ok(Redirect::to("/login?rd=%2Fdevice").into_response());
    };
    let csrf = app.store.session_csrf(&token_hash)?;
    if !ct_eq_str(f.csrf.trim(), &csrf) {
        return Ok(message_page(
            StatusCode::BAD_REQUEST,
            "Device Authorization",
            "Missing or invalid CSRF token.".into(),
        ));
    }
    let norm = normalize_user_code(&f.user_code);
    let du_key = format!("du:{norm}");
    let Some(dc_hash) = app.store.kv_get(&du_key)?.filter(|s| !s.is_empty()) else {
        return page(
            crate::templates::DeviceTpl {
                username: &user.username,
                csrf: &csrf,
                user_code: &f.user_code,
                error: "Device code not found or expired.",
                message: "",
            },
            StatusCode::BAD_REQUEST,
        );
    };
    let dc_key = format!("dc:{dc_hash}");
    let Some(raw) = app.store.kv_get(&dc_key)?.filter(|s| !s.is_empty()) else {
        return page(
            crate::templates::DeviceTpl {
                username: &user.username,
                csrf: &csrf,
                user_code: &f.user_code,
                error: "Device code expired.",
                message: "",
            },
            StatusCode::BAD_REQUEST,
        );
    };
    let mut rec: DeviceAuthRecord = serde_json::from_str(&raw)
        .map_err(|e| AppError::from(anyhow::anyhow!("corrupt device record: {e}")))?;
    if crate::now() >= rec.expires_at || rec.status != "pending" {
        return page(
            crate::templates::DeviceTpl {
                username: &user.username,
                csrf: &csrf,
                user_code: &f.user_code,
                error: "Device code has already been used or expired.",
                message: "",
            },
            StatusCode::BAD_REQUEST,
        );
    }
    if f.decision.as_deref() == Some("deny") {
        rec.status = "denied".into();
        app.store
            .kv_set(&dc_key, &serde_json::to_string(&rec).unwrap_or_default())?;
        app.store.kv_set(&du_key, "")?;
        app.store
            .audit("oauth_device_denied", &user.username, "", &rec.client_id)?;
        return page(
            crate::templates::DeviceTpl {
                username: &user.username,
                csrf: &csrf,
                user_code: "",
                error: "",
                message: "Device authorization request denied.",
            },
            StatusCode::OK,
        );
    }
    rec.status = "approved".into();
    rec.user_id = Some(user.id);
    app.store
        .kv_set(&dc_key, &serde_json::to_string(&rec).unwrap_or_default())?;
    app.store.kv_set(&du_key, "")?;
    app.store
        .audit("oauth_device_approved", &user.username, "", &rec.client_id)?;
    page(
        crate::templates::DeviceTpl {
            username: &user.username,
            csrf: &csrf,
            user_code: "",
            error: "",
            message: "Device approved. You may now return to your CLI or device.",
        },
        StatusCode::OK,
    )
}
