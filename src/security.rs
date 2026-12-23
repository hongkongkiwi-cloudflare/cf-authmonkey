//! Perimeter security controls: Geo/Country & IP allow/deny lists, mTLS client cert
//! extraction, and Cloudflare Turnstile verification.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::config::{SecurityConfig, TurnstileConfig};
use crate::web::App;

/// Extract the best-effort client IP from request headers.
/// Honors `CF-Connecting-IP` when `trust_cf_headers` is enabled, then `X-Forwarded-For`
/// (left-most entry), then `X-Real-IP`.
pub fn client_ip(headers: &HeaderMap, sec: &SecurityConfig) -> String {
    if sec.trust_cf_headers()
        && let Some(ip) = header_str(headers, "cf-connecting-ip")
    {
        return ip.to_string();
    }
    if let Some(xff) = header_str(headers, "x-forwarded-for")
        && let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return first.to_string();
    }
    if let Some(xri) = header_str(headers, "x-real-ip") {
        return xri.to_string();
    }
    String::new()
}

/// Extract the ISO 3166-1 alpha-2 country code from request headers.
/// Honors `CF-IPCountry` (Cloudflare) when `trust_cf_headers` is enabled, then
/// `X-Country-Code` / `X-Geo-Country` (nginx/HAProxy/Caddy GeoIP modules).
/// Ignores Cloudflare's sentinel values `XX` (unknown) and `T1` (Tor) when empty-checking
/// is desired, though callers receive the uppercased 2-letter code as-is so `T1` can be
/// explicitly denied or allowed in `country_denylist` / `country_allowlist`.
pub fn client_country(headers: &HeaderMap, sec: &SecurityConfig) -> String {
    if sec.trust_cf_headers()
        && let Some(cc) = header_str(headers, "cf-ipcountry")
    {
        return cc.to_ascii_uppercase();
    }
    if let Some(cc) =
        header_str(headers, "x-country-code").or_else(|| header_str(headers, "x-geo-country"))
    {
        return cc.to_ascii_uppercase();
    }
    String::new()
}

/// Extract verified mTLS client certificate Common Name (CN) when present.
pub fn client_mtls_cn(headers: &HeaderMap, sec: &SecurityConfig) -> Option<String> {
    let name = sec.mtls_header();
    header_str(headers, name).map(str::to_string)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Global Axum middleware enforcing IP and Country allow/deny lists configured in `[security]`.
/// Bypassed for health endpoints (`/healthz`, `/livez`, `/readyz`) and `security.bypass_paths`.
pub async fn geo_ip_gate(State(app): State<Arc<App>>, req: Request<Body>, next: Next) -> Response {
    let sec = &app.cfg.security;
    if sec.ip_allowlist.is_empty()
        && sec.ip_denylist.is_empty()
        && sec.country_allowlist.is_empty()
        && sec.country_denylist.is_empty()
    {
        return next.run(req).await;
    }
    let path = req.uri().path();
    if sec.is_bypass_path(path) {
        return next.run(req).await;
    }
    let ip = client_ip(req.headers(), sec);
    let country = client_country(req.headers(), sec);
    if let Err(reason) = sec.check_access(&ip, &country) {
        tracing::warn!(
            ip = %ip,
            country = %country,
            path = %path,
            reason = %reason,
            "request blocked by perimeter security policy"
        );
        let _ = app.store.audit(
            "perimeter_blocked",
            &ip,
            &country,
            &format!("{reason} path={path}"),
        );
        let wants_json = req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("application/json"))
            || path.starts_with("/api/")
            || path.starts_with("/.well-known/");
        let mut resp = if wants_json {
            (
                StatusCode::FORBIDDEN,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::json!({
                    "error": "access_denied",
                    "reason": reason,
                })
                .to_string(),
            )
                .into_response()
        } else {
            (
                StatusCode::FORBIDDEN,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                format!("Access denied ({reason})"),
            )
                .into_response()
        };
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        return resp;
    }
    next.run(req).await
}

/// Verify a Cloudflare Turnstile response token (`cf-turnstile-response`).
/// Returns `Ok(())` immediately if Turnstile is not enabled in config.
pub fn verify_turnstile(
    cfg: Option<&TurnstileConfig>,
    token: Option<&str>,
    remote_ip: &str,
) -> Result<(), &'static str> {
    let Some(cfg) = cfg.filter(|c| c.is_enabled()) else {
        return Ok(());
    };
    let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err("Please complete the human verification challenge.");
    };
    let secret_env = cfg.secret_env_name();
    let secret = std::env::var(secret_env).unwrap_or_default();
    if secret.trim().is_empty() {
        tracing::error!(
            env = %secret_env,
            "Turnstile enabled but secret environment variable is missing"
        );
        return Err("Bot verification is temporarily unavailable.");
    }
    let url = cfg.effective_verify_url();
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(5))
        .build();
    let mut form: Vec<(&str, &str)> = vec![("secret", secret.trim()), ("response", tok)];
    if !remote_ip.is_empty() {
        form.push(("remoteip", remote_ip));
    }
    let res = agent.post(url).send_form(&form);
    match res {
        Ok(response) => {
            let body: serde_json::Value = response
                .into_json()
                .unwrap_or_else(|_| serde_json::json!({}));
            if body
                .get("success")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                Ok(())
            } else {
                tracing::warn!(
                    errors = ?body.get("error-codes"),
                    "Turnstile verification failed"
                );
                Err("Human verification failed. Please try again.")
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "Turnstile verification request error");
            Err("Human verification could not be completed. Please try again.")
        }
    }
}
