//! Optional distributed cache and rate-limit backend supporting Redis and Cloudflare KV.
//!
//! When neither Redis nor Cloudflare KV is configured, `Cache` acts as a lightweight
//! no-op so AuthMonkey continues working seamlessly with its primary database alone.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use redis::Commands;

use crate::config::CacheConfig;

const DEFAULT_CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const DEFAULT_KEY_PREFIX: &str = "authmonkey:";

enum CacheBackend {
    None,
    Redis {
        client: redis::Client,
        prefix: String,
    },
    CloudflareKv {
        account_id: String,
        namespace_id: String,
        api_token: String,
        api_base: String,
        prefix: String,
        agent: ureq::Agent,
    },
}

/// Distributed cache & rate-limit store (Redis, Cloudflare KV, or disabled).
pub struct Cache {
    backend: CacheBackend,
}

impl Cache {
    /// Create a disabled no-op cache.
    pub fn disabled() -> Self {
        Self {
            backend: CacheBackend::None,
        }
    }

    /// Build a cache backend from `[cache]` configuration.
    pub fn from_config(cfg: Option<&CacheConfig>) -> Result<Self> {
        let Some(cfg) = cfg else {
            return Ok(Self::disabled());
        };
        let prefix = cfg
            .key_prefix
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_KEY_PREFIX)
            .to_string();

        if let Some(url) = cfg.redis_url.as_deref().filter(|s| !s.trim().is_empty()) {
            let client =
                redis::Client::open(url).with_context(|| format!("invalid redis_url: {url}"))?;
            return Ok(Self {
                backend: CacheBackend::Redis { client, prefix },
            });
        }

        if let (Some(account_id), Some(namespace_id)) = (
            cfg.kv_account_id
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
            cfg.kv_namespace_id
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
        ) {
            let token_env = cfg
                .kv_api_token_env
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("CLOUDFLARE_API_TOKEN");
            let api_token = std::env::var(token_env).with_context(|| {
                format!("Cloudflare KV configured but env var {token_env} is not set")
            })?;
            let api_base = cfg
                .kv_api_base
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_CF_API_BASE)
                .trim_end_matches('/')
                .to_string();
            let agent = ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(3))
                .timeout(Duration::from_secs(5))
                .build();
            return Ok(Self {
                backend: CacheBackend::CloudflareKv {
                    account_id: account_id.trim().to_string(),
                    namespace_id: namespace_id.trim().to_string(),
                    api_token,
                    api_base,
                    prefix,
                    agent,
                },
            });
        }

        Ok(Self::disabled())
    }

    /// True if Redis or Cloudflare KV is configured.
    pub fn is_enabled(&self) -> bool {
        !matches!(self.backend, CacheBackend::None)
    }

    /// Short name of the active cache backend for logs/healthchecks.
    pub fn backend_name(&self) -> &'static str {
        match self.backend {
            CacheBackend::None => "none",
            CacheBackend::Redis { .. } => "redis",
            CacheBackend::CloudflareKv { .. } => "cloudflare-kv",
        }
    }

    fn prefixed(&self, key: &str) -> String {
        match &self.backend {
            CacheBackend::None => key.to_string(),
            CacheBackend::Redis { prefix, .. } | CacheBackend::CloudflareKv { prefix, .. } => {
                format!("{prefix}{key}")
            }
        }
    }

    /// Verify connectivity to the configured cache backend.
    pub fn ping(&self) -> Result<()> {
        match &self.backend {
            CacheBackend::None => Ok(()),
            CacheBackend::Redis { client, .. } => {
                let mut conn = client
                    .get_connection_with_timeout(Duration::from_secs(2))
                    .context("redis connect failed")?;
                let pong: String = redis::cmd("PING")
                    .query(&mut conn)
                    .context("redis PING failed")?;
                if pong.eq_ignore_ascii_case("PONG") {
                    Ok(())
                } else {
                    Err(anyhow!("unexpected redis PING response: {pong}"))
                }
            }
            CacheBackend::CloudflareKv {
                account_id,
                namespace_id,
                api_token,
                api_base,
                agent,
                ..
            } => {
                let url = format!(
                    "{api_base}/accounts/{account_id}/storage/kv/namespaces/{namespace_id}/keys?limit=1"
                );
                let resp = agent
                    .get(&url)
                    .set("Authorization", &format!("Bearer {api_token}"))
                    .call()
                    .context("cloudflare kv ping failed")?;
                if resp.status() >= 200 && resp.status() < 300 {
                    Ok(())
                } else {
                    Err(anyhow!(
                        "cloudflare kv ping returned HTTP {}",
                        resp.status()
                    ))
                }
            }
        }
    }

    /// Fetch a string value by key.
    pub fn get(&self, key: &str) -> Result<Option<String>> {
        let full_key = self.prefixed(key);
        match &self.backend {
            CacheBackend::None => Ok(None),
            CacheBackend::Redis { client, .. } => {
                let mut conn = client
                    .get_connection_with_timeout(Duration::from_secs(2))
                    .context("redis connect failed")?;
                let val: Option<String> = conn.get(&full_key).context("redis GET failed")?;
                Ok(val)
            }
            CacheBackend::CloudflareKv {
                account_id,
                namespace_id,
                api_token,
                api_base,
                agent,
                ..
            } => {
                let encoded = percent_encode_key(&full_key);
                let url = format!(
                    "{api_base}/accounts/{account_id}/storage/kv/namespaces/{namespace_id}/values/{encoded}"
                );
                match agent
                    .get(&url)
                    .set("Authorization", &format!("Bearer {api_token}"))
                    .call()
                {
                    Ok(resp) => Ok(Some(resp.into_string().context("read kv body")?)),
                    Err(ureq::Error::Status(404, _)) => Ok(None),
                    Err(e) => Err(anyhow!("cloudflare kv GET failed: {e}")),
                }
            }
        }
    }

    /// Store a string value with a TTL in seconds.
    pub fn set_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<()> {
        let full_key = self.prefixed(key);
        match &self.backend {
            CacheBackend::None => Ok(()),
            CacheBackend::Redis { client, .. } => {
                let mut conn = client
                    .get_connection_with_timeout(Duration::from_secs(2))
                    .context("redis connect failed")?;
                let _: () = conn
                    .set_ex(&full_key, value, ttl_secs.max(1))
                    .context("redis SETEX failed")?;
                Ok(())
            }
            CacheBackend::CloudflareKv {
                account_id,
                namespace_id,
                api_token,
                api_base,
                agent,
                ..
            } => {
                // Cloudflare KV requires expiration_ttl >= 60 seconds.
                let ttl = ttl_secs.max(60);
                let encoded = percent_encode_key(&full_key);
                let url = format!(
                    "{api_base}/accounts/{account_id}/storage/kv/namespaces/{namespace_id}/values/{encoded}?expiration_ttl={ttl}"
                );
                agent
                    .put(&url)
                    .set("Authorization", &format!("Bearer {api_token}"))
                    .set("Content-Type", "text/plain; charset=utf-8")
                    .send_string(value)
                    .context("cloudflare kv PUT failed")?;
                Ok(())
            }
        }
    }

    /// Delete a key from the cache.
    pub fn del(&self, key: &str) -> Result<()> {
        let full_key = self.prefixed(key);
        match &self.backend {
            CacheBackend::None => Ok(()),
            CacheBackend::Redis { client, .. } => {
                let mut conn = client
                    .get_connection_with_timeout(Duration::from_secs(2))
                    .context("redis connect failed")?;
                let _: () = conn.del(&full_key).context("redis DEL failed")?;
                Ok(())
            }
            CacheBackend::CloudflareKv {
                account_id,
                namespace_id,
                api_token,
                api_base,
                agent,
                ..
            } => {
                let encoded = percent_encode_key(&full_key);
                let url = format!(
                    "{api_base}/accounts/{account_id}/storage/kv/namespaces/{namespace_id}/values/{encoded}"
                );
                match agent
                    .delete(&url)
                    .set("Authorization", &format!("Bearer {api_token}"))
                    .call()
                {
                    Ok(_) | Err(ureq::Error::Status(404, _)) => Ok(()),
                    Err(e) => Err(anyhow!("cloudflare kv DELETE failed: {e}")),
                }
            }
        }
    }

    /// Increment a counter with a TTL (for distributed rate limiting).
    /// Returns the new counter value (or 0 when cache is disabled).
    pub fn incr_ex(&self, key: &str, ttl_secs: u64) -> Result<i64> {
        let full_key = self.prefixed(key);
        match &self.backend {
            CacheBackend::None => Ok(0),
            CacheBackend::Redis { client, .. } => {
                let mut conn = client
                    .get_connection_with_timeout(Duration::from_secs(2))
                    .context("redis connect failed")?;
                let count: i64 = conn.incr(&full_key, 1).context("redis INCR failed")?;
                if count == 1 {
                    let _: () = conn
                        .expire(&full_key, ttl_secs.max(1) as i64)
                        .context("redis EXPIRE failed")?;
                }
                Ok(count)
            }
            CacheBackend::CloudflareKv { .. } => {
                let current = self
                    .get(key)?
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                let next = current.saturating_add(1);
                self.set_ex(key, &next.to_string(), ttl_secs)?;
                Ok(next)
            }
        }
    }
}

fn percent_encode_key(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
