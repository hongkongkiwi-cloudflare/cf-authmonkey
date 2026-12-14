use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};

/// Service configuration. Defaults exist so the binary runs with no config
/// file at all; production settings come from a TOML file and the
/// `GATEKEEPER_*` environment (env wins).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Address the HTTP service binds to. Keep this loopback-only: the only
    /// intended client is the reverse proxy on the same host.
    pub listen: String,
    /// SQLite database file (created and migrated on startup).
    pub database: PathBuf,
    /// Public base URL of the login portal, e.g. https://auth.example.com
    pub public_url: String,
    /// Parent domain shared by the portal and every app behind the gate.
    /// Enables the Domain= session cookie and the redirect allow-list.
    pub cookie_domain: Option<String>,
    /// Absolute session lifetime in seconds.
    pub session_ttl_secs: u64,
    /// Send cookies with Secure; defaults to true when public_url is https.
    pub secure_cookies: Option<bool>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7272".into(),
            database: PathBuf::from("gatekeeper.db"),
            public_url: "http://127.0.0.1:7272".into(),
            cookie_domain: None,
            session_ttl_secs: 12 * 3600,
            secure_cookies: None,
        }
    }
}

impl Config {
    pub fn load(file: Option<&Path>) -> anyhow::Result<Self> {
        let figment = Figment::new()
            .merge(Serialized::defaults(Config::default()))
            .merge(match file {
                Some(f) => Toml::file_exact(f),
                None => Toml::file("gatekeeper.toml"),
            })
            .merge(Env::prefixed("GATEKEEPER_"));
        let cfg: Config = figment.extract()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let base = self.public_url.trim_end_matches('/');
        if !base.starts_with("https://") && !base.starts_with("http://") {
            anyhow::bail!("public_url must be an absolute http(s) URL");
        }
        let after_scheme = base.find("://").map_or(0, |i| i + 3);
        if base[after_scheme.min(base.len())..].contains('/') {
            anyhow::bail!("public_url must not contain a path");
        }
        if self.session_ttl_secs < 300 {
            anyhow::bail!("session_ttl_secs must be at least 300");
        }
        if let Some(domain) = &self.cookie_domain {
            let d = domain.to_ascii_lowercase();
            let d = d.trim_start_matches('.');
            if d.is_empty() || !d.contains('.') || d.parse::<std::net::IpAddr>().is_ok() {
                anyhow::bail!("cookie_domain must be a DNS domain like example.com");
            }
        }
        Ok(())
    }

    /// Base URL without a trailing slash, for building login redirects.
    pub fn base_url(&self) -> &str {
        self.public_url.trim_end_matches('/')
    }

    pub fn secure(&self) -> bool {
        self.secure_cookies
            .unwrap_or_else(|| self.public_url.starts_with("https://"))
    }

    /// The `__Secure-` prefix is used whenever cookies are Secure, so the
    /// browser refuses a lookalike cookie set over plain HTTP.
    pub fn cookie_name(&self) -> &'static str {
        if self.secure() {
            "__Secure-gk_session"
        } else {
            "gk_session"
        }
    }

    /// Cookie domain without a leading dot (browsers treat both the same).
    pub fn cookie_domain(&self) -> Option<&str> {
        self.cookie_domain
            .as_deref()
            .map(|d| d.trim_start_matches('.'))
    }

    pub fn session_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.session_ttl_secs)
    }
}
