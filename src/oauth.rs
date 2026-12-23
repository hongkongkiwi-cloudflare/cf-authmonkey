//! External login providers ("sources", in Authentik terminology): Google,
//! GitHub, and any OIDC discovery-capable IdP. The identity comes from the
//! provider's user-info endpoint over the access token we obtain directly
//! from its token endpoint, so no JWT/JWKS validation is required here.

use std::sync::Mutex;

use anyhow::{Context, anyhow};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use ureq::Agent;

use crate::config::{Config, OAuthSource};
use crate::crypto;
use crate::store::Store;

pub const OAUTH_COOKIE: &str = "am_oauth";

#[derive(Debug, Clone)]
pub struct Endpoints {
    pub authorize: String,
    pub token: String,
    /// User-info URL; unused for GitHub (REST user endpoints instead).
    pub userinfo: String,
    pub scopes: Vec<String>,
    /// Send a PKCE `code_challenge` (Google and OIDC providers; GitHub does
    /// not support it, so we leave it out there).
    pub pkce: bool,
}

fn preset(kind: &str, scopes: Option<&Vec<String>>) -> Option<Endpoints> {
    let (mut e, defaults): (Endpoints, Vec<&str>) = match kind {
        "google" => (
            Endpoints {
                authorize: "https://accounts.google.com/o/oauth2/v2/auth".into(),
                token: "https://oauth2.googleapis.com/token".into(),
                userinfo: "https://openidconnect.googleapis.com/v1/userinfo".into(),
                scopes: Vec::new(),
                pkce: true,
            },
            vec!["openid", "email", "profile"],
        ),
        "github" => (
            Endpoints {
                authorize: "https://github.com/login/oauth/authorize".into(),
                token: "https://github.com/login/oauth/access_token".into(),
                userinfo: "https://api.github.com/user".into(),
                scopes: Vec::new(),
                pkce: false,
            },
            vec!["read:user", "user:email"],
        ),
        _ => return None,
    };
    e.scopes = scopes
        .cloned()
        .unwrap_or_else(|| defaults.iter().map(|s| s.to_string()).collect());
    Some(e)
}

pub fn redirect_uri(cfg: &Config, id: &str) -> String {
    format!("{}/login/oauth/{id}/callback", cfg.base_url())
}

pub fn new_verifier() -> anyhow::Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(crypto::random_token()?))
}

/// Discovery cache for `kind = "oidc"` sources.
#[derive(Default)]
pub struct Discovery {
    map: Mutex<std::collections::HashMap<String, Endpoints>>,
}

impl Discovery {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(std::collections::HashMap::new()),
        }
    }
}

/// Resolve endpoints for a source. Blocking (network for OIDC discovery);
/// call from `spawn_blocking`.
pub fn resolve(
    agent: &Agent,
    discovery: &Discovery,
    src: &OAuthSource,
) -> anyhow::Result<Endpoints> {
    if let Some(e) = preset(&src.kind, src.scopes.as_ref()) {
        return Ok(e);
    }
    {
        let map = discovery.map.lock().expect("discovery lock");
        if let Some(e) = map.get(&src.id) {
            return Ok(e.clone());
        }
    }
    let url = src
        .discovery_url
        .as_deref()
        .ok_or_else(|| anyhow!("source {} has no discovery_url", src.id))?;
    let disc_url = if url.ends_with('/') {
        format!("{url}.well-known/openid-configuration")
    } else {
        format!("{url}/.well-known/openid-configuration")
    };
    let resp = agent
        .get(&disc_url)
        .set("Accept", "application/json")
        .call()
        .map_err(|e| anyhow!("discovery request for {} failed: {e}", src.id))?;
    let disc: Value = resp.into_json().context("parse discovery document")?;
    let get = |key: &str| -> anyhow::Result<String> {
        disc.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("discovery: no {key}"))
    };
    let e = Endpoints {
        authorize: get("authorization_endpoint")?,
        token: get("token_endpoint")?,
        userinfo: get("userinfo_endpoint")?,
        scopes: src
            .scopes
            .clone()
            .unwrap_or_else(|| vec!["openid".into(), "email".into(), "profile".into()]),
        pkce: true,
    };
    discovery
        .map
        .lock()
        .expect("discovery lock")
        .insert(src.id.clone(), e.clone());
    Ok(e)
}

pub fn authorize_url(
    cfg: &Config,
    src: &OAuthSource,
    e: &Endpoints,
    state: &str,
    verifier: &str,
) -> String {
    let mut url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}",
        e.authorize,
        urlencode(&src.client_id),
        urlencode(&redirect_uri(cfg, &src.id)),
        urlencode(&e.scopes.join(" ")),
        urlencode(state),
    );
    if e.pkce {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        url.push_str("&code_challenge=");
        url.push_str(&challenge);
        url.push_str("&code_challenge_method=S256");
    }
    url
}

/// `source|state|verifier|rd`, base64url'd and HMAC-signed into one cookie-safe value.
pub fn encode_state_cookie(key: &[u8], id: &str, state: &str, verifier: &str, rd: &str) -> String {
    let payload = URL_SAFE_NO_PAD.encode(format!("{id}|{state}|{verifier}|{rd}").as_bytes());
    let sig = crypto::hex(&crypto::hmac_sha256(key, payload.as_bytes()));
    format!("{payload}.{sig}")
}

pub fn decode_state_cookie(key: &[u8], value: &str) -> Option<(String, String, String, String)> {
    let (payload, sig) = value.split_once('.')?;
    let expected = crypto::hex(&crypto::hmac_sha256(key, payload.as_bytes()));
    if !bool::from(sig.as_bytes().ct_eq(expected.as_bytes())) {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(payload.as_bytes()).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let mut it = s.splitn(4, '|');
    let id = it.next()?.to_string();
    let state = it.next()?.to_string();
    let verifier = it.next()?.to_string();
    let rd = it.next().unwrap_or("/").to_string();
    Some((id, state, verifier, rd))
}

/// Identity reported by the upstream provider.
pub struct UpstreamIdentity {
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: String,
    pub groups: Vec<String>,
}

/// Exchange the authorization code and fetch the upstream identity. Blocking.
pub fn exchange_and_identify(
    cfg: &Config,
    agent: &Agent,
    src: &OAuthSource,
    e: &Endpoints,
    code: &str,
    verifier: Option<&str>,
) -> anyhow::Result<UpstreamIdentity> {
    let secret = std::env::var(&src.client_secret_env).map_err(|_| {
        anyhow!(
            "env {} not set for source {}",
            src.client_secret_env,
            src.id
        )
    })?;
    let mut body = form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", &src.client_id),
        ("client_secret", &secret),
        ("redirect_uri", &redirect_uri(cfg, &src.id)),
    ]);
    if let Some(v) = verifier {
        body.push_str("&code_verifier=");
        body.push_str(&urlencode(v));
    }
    let resp = agent
        .post(&e.token)
        .set("Accept", "application/json")
        .set("Content-Type", "application/x-www-form-urlencoded")
        .send_string(&body)
        .map_err(|e| anyhow!("token endpoint failed: {e}"))?;
    let token_json: Value = resp.into_json().context("decode token response")?;
    let access_token = token_json
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("token response has no access_token"))?
        .to_string();
    identify(
        agent,
        e,
        &access_token,
        &src.kind,
        src.groups_claim.as_deref().unwrap_or("groups"),
    )
}

fn identify(
    agent: &Agent,
    e: &Endpoints,
    access_token: &str,
    kind: &str,
    groups_claim: &str,
) -> anyhow::Result<UpstreamIdentity> {
    if kind == "github" {
        let user: Value = get_json(
            agent,
            &e.userinfo,
            access_token,
            "application/vnd.github+json",
        )?;
        let subject = user
            .get("id")
            .and_then(Value::as_i64)
            .map(|i| i.to_string())
            .ok_or_else(|| anyhow!("github: no user id"))?;
        // Only a verified address from /user/emails may be used to match or
        // provision a local account.
        let mut email = None;
        let mut email_verified = false;
        if let Ok(emails) = get_json(
            agent,
            "https://api.github.com/user/emails",
            access_token,
            "application/vnd.github+json",
        ) {
            let chosen = emails
                .as_array()
                .and_then(|arr| {
                    arr.iter()
                        .filter(|x| x.get("verified").and_then(Value::as_bool).unwrap_or(false))
                        .find(|x| x.get("primary").and_then(Value::as_bool).unwrap_or(false))
                        .or_else(|| {
                            arr.iter().find(|x| {
                                x.get("verified").and_then(Value::as_bool).unwrap_or(false)
                            })
                        })
                })
                .and_then(|x| x.get("email"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if chosen.is_some() {
                email = chosen;
                email_verified = true;
            }
        }
        if email.is_none() {
            email = user
                .get("email")
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty())
                .map(str::to_owned);
        }
        let name = user
            .get("name")
            .or_else(|| user.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(UpstreamIdentity {
            subject,
            email,
            email_verified,
            name,
            groups: Vec::new(),
        })
    } else {
        let user: Value = get_json(agent, &e.userinfo, access_token, "application/json")?;
        let subject = user
            .get("sub")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("userinfo: no sub claim"))?;
        let email = user
            .get("email")
            .and_then(Value::as_str)
            .filter(|v| !v.trim().is_empty())
            .map(str::to_owned);
        let email_verified = email.is_some()
            && match user.get("email_verified") {
                Some(Value::Bool(b)) => *b,
                Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
                _ => false,
            };
        let groups = match user.get(groups_claim) {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            Some(Value::String(s)) => s
                .split([',', ' '])
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        Ok(UpstreamIdentity {
            subject,
            email,
            email_verified,
            name: user
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            groups,
        })
    }
}

fn get_json(agent: &Agent, url: &str, token: &str, accept: &str) -> anyhow::Result<Value> {
    let resp = agent
        .get(url)
        .set("Authorization", &format!("Bearer {token}"))
        .set("Accept", accept)
        .set("User-Agent", "authmonkey")
        .call()
        .map_err(|e| anyhow!("GET {url} failed: {e}"))?;
    resp.into_json()
        .with_context(|| format!("decode JSON from {url}"))
}

pub enum Mapped {
    User { user_id: i64, username: String },
    Denied(String),
}

fn sync_mapped_groups(
    store: &Store,
    src: &OAuthSource,
    username: &str,
    upstream_groups: &[String],
) -> anyhow::Result<()> {
    if src.group_map.is_empty() || upstream_groups.is_empty() {
        return Ok(());
    }
    for ug in upstream_groups {
        if let Some(local_group) = src.group_map.get(ug)
            && crate::config::valid_group_name(local_group)
        {
            store.add_group(username, local_group)?;
        }
    }
    Ok(())
}

/// Turn an upstream identity into a local user: linked subject first, then a
/// matching enabled account by verified e-mail, then (if the source allows)
/// a fresh auto-provisioned user in the source's default groups.
pub fn map_identity(
    store: &Store,
    src: &OAuthSource,
    ident: &UpstreamIdentity,
) -> anyhow::Result<Mapped> {
    if let Some(uid) = store.linked_user_id(&src.id, &ident.subject)?
        && let Some(u) = store.find_user_by_id(uid)?
    {
        if u.enabled {
            sync_mapped_groups(store, src, &u.username, &ident.groups)?;
            return Ok(Mapped::User {
                user_id: u.id,
                username: u.username,
            });
        }
        return Ok(Mapped::Denied("account disabled".into()));
    }
    let Some(email) = ident
        .email
        .clone()
        .filter(|e| !e.trim().is_empty() && ident.email_verified)
    else {
        return Ok(Mapped::Denied(
            "the provider did not share a verified e-mail address".into(),
        ));
    };
    if let Some((uid, enabled)) = store.user_by_email_any(&email)? {
        if !enabled {
            return Ok(Mapped::Denied("account disabled".into()));
        }
        let username = store
            .find_user_by_id(uid)?
            .map(|u| u.username)
            .unwrap_or_default();
        store.link_identity(&src.id, &ident.subject, uid, &email)?;
        sync_mapped_groups(store, src, &username, &ident.groups)?;
        return Ok(Mapped::User {
            user_id: uid,
            username,
        });
    }
    if !src.auto_provision.unwrap_or(false) {
        return Ok(Mapped::Denied("account not linked to this provider".into()));
    }
    let base = sanitize_username(email.split('@').next().unwrap_or("user"));
    let mut username = base.clone();
    let mut n = 2;
    let user_id = loop {
        match store.create_oauth_user(&username, &ident.name, &email) {
            Ok(id) => break id,
            Err(crate::store::StoreError::UsernameTaken) => {
                username = format!("{base}-{n}");
                n += 1;
                if n > 50 {
                    return Err(anyhow!("cannot derive a free username for {email}"));
                }
            }
            Err(e) => return Err(e.into()),
        }
    };
    store.link_identity(&src.id, &ident.subject, user_id, &email)?;
    for group in src.default_groups.clone().unwrap_or_default() {
        store.add_group(&username, &group)?;
    }
    sync_mapped_groups(store, src, &username, &ident.groups)?;
    Ok(Mapped::User { user_id, username })
}

fn sanitize_username(raw: &str) -> String {
    let mut s: String = raw
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .collect();
    while s.starts_with('.') || s.starts_with('-') {
        s.remove(0);
    }
    while s.ends_with('.') || s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() {
        s = "user".into();
    }
    s.truncate(48);
    s
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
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

fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
}
