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
use axum::extract::{Form, OriginalUri, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::CookieJar;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::crypto;
use crate::store::{Client, RefreshOutcome, Store};
use crate::templates::{ConsentTpl, ScopeView};
use crate::web::{App, AppError, current_session, message_page, page, percent_encode};

pub const SUPPORTED_SCOPES: &[&str] = &["openid", "profile", "email", "mcp"];
const ACCESS_TTL: i64 = 3600;
const REFRESH_TTL: i64 = 30 * 86400;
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

// ---- discovery ----

pub async fn metadata(State(app): State<Arc<App>>) -> Response {
    let base = app.cfg.base_url();
    let meta = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "registration_endpoint": app.cfg.dcr_enabled().then(|| format!("{base}/register")),
        "introspection_endpoint": format!("{base}/introspect"),
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "revocation_endpoint": format!("{base}/revoke"),
        "scopes_supported": SUPPORTED_SCOPES,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "name", "email", "nonce"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
    });
    let mut resp = Json(meta).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

/// RFC 8037-style JWKS document for the signing key.
pub async fn jwks(State(app): State<Arc<App>>) -> Response {
    let seed = match jwt_seed(&app) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "jwks: no signing seed");
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"keys": []}))).into_response();
        }
    };
    let Some(kid) = crypto::jwt_kid(&seed) else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"keys": []}))).into_response();
    };
    let doc = json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": crypto::jwt_jwk_x(&seed),
        }]
    });
    let mut resp = Json(doc).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("public, max-age=300"),
    );
    resp
}

// ---- shared helpers ----

const JWT_SEED_KV: &str = "jwt_ed25519_seed";

/// The persisted Ed25519 seed (hex); generated once and stored in config_kv.
pub fn jwt_seed(app: &App) -> anyhow::Result<String> {
    if let Some(hex_seed) = app.store.kv_get(JWT_SEED_KV)? {
        return Ok(hex_seed);
    }
    let seed = crypto::hex(&crypto::random_token()?);
    app.store.kv_set(JWT_SEED_KV, &seed)?;
    Ok(seed)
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

fn redirect_allowed(client: &Client, uri: &str) -> bool {
    !uri.is_empty() && client.redirect_uris.iter().any(|u| u == uri)
}

fn loopback(uri: &str) -> bool {
    crate::config::is_loopback_uri(uri)
}

/// Extract `Authorization: Basic` credentials, falling back to form fields.
fn client_credentials(
    headers: &HeaderMap,
    form_id: Option<&str>,
    form_secret: Option<&str>,
) -> (Option<String>, Option<String>) {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(b64) = auth.strip_prefix("Basic ")
        && let Ok(raw) = STANDARD.decode(b64.trim())
        && let Ok(s) = String::from_utf8(raw)
        && let Some((id, secret)) = s.split_once(':')
    {
        return (Some(id.to_string()), Some(secret.to_string()));
    }
    (form_id.map(str::to_owned), form_secret.map(str::to_owned))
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
    let client = app
        .store
        .find_client(&id)
        .map_err(|e| AppError::from(e).into_response())
        .and_then(|c| c.ok_or_else(|| unauthorized_client("unknown client")))?;
    if client.secret_hash.is_empty() {
        if form_secret.is_some_and(|s| !s.is_empty()) || require_secret {
            return Err(unauthorized_client("client has no secret configured"));
        }
        return Ok(client);
    }
    let (_, secret) = client_credentials(headers, form_id, form_secret);
    let Some(secret) = secret else {
        return Err(unauthorized_client("client secret required"));
    };
    if !ct_eq_str(&hash_token(&secret), &client.secret_hash) {
        return Err(unauthorized_client("bad client secret"));
    }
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
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Basic"),
    );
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
    resp
}

fn json_response(body: serde_json::Value, status: StatusCode) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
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
    let seed = jwt_seed(app)?;
    let user = match user_id {
        Some(id) => app.store.find_user_by_id(id)?,
        None => None,
    };
    let sub = user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_else(|| client_id.to_string());
    let mut claims = json!({
        "iss": app.cfg.base_url(),
        "sub": sub,
        "client_id": client_id,
        "scope": scope,
        "jti": crypto::hex(&crypto::random_token()?),
        "iat": now,
        "exp": now + ACCESS_TTL,
    });
    if !resource.is_empty() {
        claims["resource"] = json!(resource);
    }
    let access =
        crypto::jwt_sign(&seed, &claims).ok_or_else(|| anyhow::anyhow!("sign access token"))?;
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
            "sub": user.username,
            "aud": client_id,
            "iat": now,
            "exp": now + ACCESS_TTL,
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

#[derive(Deserialize)]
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
}

struct AuthorizeRequest {
    client: Client,
    redirect_uri: String,
    scope: Vec<String>,
    state: String,
    challenge: String,
    resource: String,
    nonce: String,
}

fn parse_authorize(app: &App, q: &AuthorizeQuery) -> Result<AuthorizeRequest, Response> {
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
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "Only response_type=code is supported.".into(),
        ));
    }
    let Some(scope) = valid_scope(q.scope.as_deref().unwrap_or("")) else {
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "Unsupported scope.".into(),
        ));
    };
    let allowed = scope.iter().all(|s| client.scopes.contains(s));
    if !allowed {
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "Scope exceeds what this application may request.".into(),
        ));
    }
    let Some(challenge) = q.code_challenge.as_deref().map(str::to_owned) else {
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "PKCE code_challenge is required.".into(),
        ));
    };
    if q.code_challenge_method.as_deref() != Some("S256")
        || challenge.len() != CHALLENGE_LEN
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(message_page(
            StatusCode::BAD_REQUEST,
            "Authorize",
            "code_challenge_method must be S256.".into(),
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
    })
}

fn redirect_with_code(
    app: &App,
    req: &AuthorizeRequest,
    user_id: i64,
    error: Option<&str>,
) -> Result<Response, AppError> {
    let mut url = if let Some(err) = error {
        format!("{}?error={}", req.redirect_uri, percent_encode(err))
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
        format!("{}?code={}", req.redirect_uri, percent_encode(&code))
    };
    if !req.state.is_empty() {
        url.push_str("&state=");
        url.push_str(&percent_encode(&req.state));
    }
    Ok(Redirect::to(url.as_str()).into_response())
}

pub async fn authorize_get(
    State(app): State<Arc<App>>,
    jar: CookieJar,
    OriginalUri(uri): OriginalUri,
    Query(q): Query<AuthorizeQuery>,
) -> Result<Response, AppError> {
    let req = match parse_authorize(&app, &q) {
        Ok(r) => r,
        Err(resp) => return Ok(resp),
    };
    let Some((user, token_hash)) = current_session(&app, &jar).await? else {
        // Keep the return target relative to the portal so it survives strict
        // cookie_domain / single-host rules.
        let here = uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/authorize");
        return Ok(
            Redirect::to(format!("/login?rd={}", percent_encode(here)).as_str()).into_response(),
        );
    };
    if app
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
            if !ct_eq_str(&pkce_challenge(verifier), &grant.code_challenge) {
                return Ok(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                ));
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
            match app
                .store
                .use_refresh_token(&hash_token(refresh), crate::now())?
            {
                RefreshOutcome::Valid(data) if data.client_id == client.id => {
                    let body = issue_tokens(
                        &app,
                        Some(data.user_id),
                        &client.id,
                        &data.scope,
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
        _ => Ok(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be authorization_code, refresh_token or client_credentials",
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
        return Ok(Json(json!({"active": false})).into_response());
    };
    // JWTs must carry a valid EdDSA signature (the seed rotates → old JWTs die).
    let is_jwt = token.matches('.').count() == 2;
    if is_jwt && crypto::jwt_verify(&jwt_seed(&app)?, token).is_none() {
        return Ok(Json(json!({"active": false})).into_response());
    }
    let Some(info) = app
        .store
        .find_access_token(&hash_token(token), crate::now())?
    else {
        return Ok(Json(json!({"active": false})).into_response());
    };
    // Tokens die with their user.
    if let Some(user_id) = info.user_id {
        let enabled = app
            .store
            .find_user_by_id(user_id)?
            .map(|u| u.enabled)
            .unwrap_or(false);
        if !enabled {
            return Ok(Json(json!({"active": false})).into_response());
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
        body["sub"] = json!(name);
        body["username"] = json!(name);
    } else {
        body["sub"] = json!(info.client_id);
    }
    if !info.resource.is_empty() {
        body["resource"] = json!(info.resource);
    }
    Ok(Json(body).into_response())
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
    if is_jwt && crypto::jwt_verify(&jwt_seed(&app)?, token).is_none() {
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
    let mut body = json!({ "sub": user.username });
    if scopes.contains(&"profile") && !user.display_name.is_empty() {
        body["name"] = json!(user.display_name);
    }
    if scopes.contains(&"email") && !user.email.is_empty() {
        body["email"] = json!(user.email);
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
    Json(f): Json<RegisterForm>,
) -> Result<Response, AppError> {
    if !app.cfg.dcr_enabled() {
        return Ok(token_error(
            StatusCode::NOT_FOUND,
            "invalid_request",
            "dynamic registration is disabled",
        ));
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
    });
    if let Some(secret) = secret {
        body["client_secret"] = json!(secret);
    }
    Ok(json_response(body, StatusCode::OK))
}
