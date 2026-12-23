use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use crate::crypto;
use crate::store::{Store, WebhookRow};

const CURSOR_KEY: &str = "webhook_cursor";

fn event_matches(events: &str, event: &str) -> bool {
    let list: Vec<String> = events
        .split([',', ' ', '\t', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    list.is_empty() || list.iter().any(|e| e == "*" || e == event)
}

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(5))
        .timeout_write(Duration::from_secs(5))
        .redirects(0)
        .build()
}

/// Validate a webhook URL against SSRF (blocks link-local/metadata/RFC1918 IP literals,
/// allows HTTPS and explicit loopback for local testing).
pub fn is_safe_webhook_url(url: &str) -> Result<(), String> {
    if crate::config::is_loopback_uri(url) {
        return Ok(());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("webhook url must be https (or loopback http)".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("webhook url has invalid authority".into());
    }
    let host = if let Some(after) = authority.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("webhook url is missing host".into());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if blocked {
            return Err("webhook url cannot target private or link-local IP addresses".into());
        }
    }
    Ok(())
}

fn deliver(hook: &WebhookRow, event: &str, event_id: i64, body: &str) -> (i64, String, i64) {
    let agent = http_agent();
    let sig = crypto::hex(&crypto::hmac_sha256(
        hook.secret.as_bytes(),
        body.as_bytes(),
    ));
    let mut last_status = 0;
    let mut last_error = String::new();
    for attempt in 1..=2 {
        let res = agent
            .post(&hook.url)
            .set("Content-Type", "application/json")
            .set("User-Agent", "authmonkey-webhook/1")
            .set("X-AuthMonkey-Event", event)
            .set("X-AuthMonkey-Delivery", &event_id.to_string())
            .set("X-AuthMonkey-Signature", &format!("sha256={sig}"))
            .send_string(body);
        match res {
            Ok(resp) => {
                return (i64::from(resp.status()), String::new(), attempt);
            }
            Err(ureq::Error::Status(code, _)) => {
                last_status = i64::from(code);
                last_error = format!("HTTP {code}");
            }
            Err(e) => {
                last_status = 0;
                last_error = e.to_string();
            }
        }
    }
    (last_status, last_error, 2)
}

/// Initialize the delivery cursor to the latest audit row so enabling webhooks
/// doesn't replay historical events.
pub fn init_cursor(store: &Store) -> anyhow::Result<()> {
    if store.kv_get(CURSOR_KEY)?.is_none() {
        let max_id = store.max_audit_id()?;
        store.kv_set(CURSOR_KEY, &max_id.to_string())?;
    }
    Ok(())
}

/// Send one audit event to every matching enabled webhook. Returns number of
/// deliveries attempted.
pub fn dispatch_once(store: &Arc<Store>) -> anyhow::Result<usize> {
    init_cursor(store)?;
    let cursor: i64 = store
        .kv_get(CURSOR_KEY)?
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let events = store.audit_after(cursor, 200)?;
    if events.is_empty() {
        return Ok(0);
    }
    let hooks: Vec<WebhookRow> = store
        .list_webhooks()?
        .into_iter()
        .filter(|w| w.enabled)
        .collect();
    let mut delivered = 0;
    let mut last_id = cursor;
    for (id, ts, event, username, remote, detail) in &events {
        last_id = *id;
        let payload = json!({
            "id": id,
            "ts": ts,
            "event": event,
            "username": username,
            "remote": remote,
            "detail": detail,
        })
        .to_string();
        for hook in &hooks {
            if !event_matches(&hook.events, event) {
                continue;
            }
            let (status, error, attempts) = deliver(hook, event, *id, &payload);
            let now = crate::now();
            let delivered_at = if (200..300).contains(&status) { now } else { 0 };
            let _ = store.record_webhook_delivery(
                hook.id,
                event,
                *id,
                status,
                &error,
                attempts,
                delivered_at,
            );
            delivered += 1;
        }
    }
    store.kv_set(CURSOR_KEY, &last_id.to_string())?;
    Ok(delivered)
}

/// Send a synthetic `webhook.test` event to one webhook (admin test button).
pub fn send_test(hook: &WebhookRow, http: &ureq::Agent) -> (i64, String) {
    let payload = json!({
        "id": 0,
        "ts": crate::now(),
        "event": "webhook.test",
        "username": "admin",
        "remote": "local",
        "detail": "test delivery",
    })
    .to_string();
    let sig = crypto::hex(&crypto::hmac_sha256(
        hook.secret.as_bytes(),
        payload.as_bytes(),
    ));
    match http
        .post(&hook.url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "authmonkey-webhook/1")
        .set("X-AuthMonkey-Event", "webhook.test")
        .set("X-AuthMonkey-Delivery", "test")
        .set("X-AuthMonkey-Signature", &format!("sha256={sig}"))
        .send_string(&payload)
    {
        Ok(resp) => (i64::from(resp.status()), String::new()),
        Err(ureq::Error::Status(code, _)) => (i64::from(code), format!("HTTP {code}")),
        Err(e) => (0, e.to_string()),
    }
}
