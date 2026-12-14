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
    /// External login providers (Authentik-style "sources"): Google, GitHub
    /// or any OIDC discovery endpoint. Secrets come from the environment.
    #[serde(default)]
    pub sources: Vec<OAuthSource>,
    /// Per-app access policy: which groups may pass verify for a host.
    /// Hosts without a policy only require a valid session.
    #[serde(default)]
    pub policies: Vec<Policy>,
    /// Audit rows older than this are pruned on login. 0 keeps forever.
    #[serde(default = "default_audit_retention")]
    pub audit_retention_days: u64,
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn default_audit_retention() -> u64 {
    90
}

/// An external login provider ("source", in Authentik terminology).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthSource {
    /// Slug used in URLs, e.g. `google`.
    pub id: String,
    /// Button label on the login page.
    pub label: String,
    /// `google`, `github`, or `oidc` (any discovery-capable provider).
    #[serde(rename = "type")]
    pub kind: String,
    /// Required for `kind = "oidc"`: the issuer discovery URL.
    pub discovery_url: Option<String>,
    pub client_id: String,
    /// Environment variable holding the client secret; never the TOML file.
    pub client_secret_env: String,
    /// Override the preset scopes.
    pub scopes: Option<Vec<String>>,
    /// Create a local user on first successful upstream login (matched by
    /// linked subject, then by verified e-mail). Default: false.
    pub auto_provision: Option<bool>,
    /// Groups granted to auto-provisioned users.
    pub default_groups: Option<Vec<String>>,
}

/// Requests to `host` through the proxy require one of `groups`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub host: String,
    pub groups: Vec<String>,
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
            sources: Vec::new(),
            policies: Vec::new(),
            audit_retention_days: default_audit_retention(),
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
        let mut seen = std::collections::HashSet::new();
        for s in &self.sources {
            if !is_slug(&s.id) {
                anyhow::bail!("source id must be 1-32 chars of [a-z0-9-]: {:?}", s.id);
            }
            if !seen.insert(s.id.clone()) {
                anyhow::bail!("duplicate source id: {}", s.id);
            }
            if s.label.trim().is_empty() {
                anyhow::bail!("source {} needs a label", s.id);
            }
            if !matches!(s.kind.as_str(), "google" | "github" | "oidc") {
                anyhow::bail!("source {} type must be google, github or oidc", s.id);
            }
            if s.kind == "oidc"
                && s.discovery_url
                    .as_deref()
                    .is_none_or(|u| !u.starts_with("https://"))
            {
                anyhow::bail!("source {} (oidc) needs an https discovery_url", s.id);
            }
            if s.client_id.trim().is_empty() || s.client_secret_env.trim().is_empty() {
                anyhow::bail!("source {} needs client_id and client_secret_env", s.id);
            }
        }
        for p in &self.policies {
            let host = p.host.to_ascii_lowercase();
            if host.is_empty() || !host.contains('.') {
                anyhow::bail!("policy host must be a DNS name, got {:?}", p.host);
            }
            if p.groups.is_empty() {
                anyhow::bail!("policy for {} needs at least one group", p.host);
            }
        }
        Ok(())
    }

    pub fn source(&self, id: &str) -> Option<&OAuthSource> {
        self.sources.iter().find(|s| s.id == id)
    }

    /// Policy for a proxy host (port stripped, case-insensitive).
    pub fn policy_for(&self, host: &str) -> Option<&Policy> {
        let host = host.split(':').next().unwrap_or("").to_ascii_lowercase();
        self.policies.iter().find(|p| p.host == host)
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
