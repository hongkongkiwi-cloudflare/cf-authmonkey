use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};

/// Service configuration. Defaults exist so the binary runs with no config
/// file at all; production settings come from a TOML file and the
/// `AUTHMONKEY_*` environment (env wins).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Address the HTTP service binds to. Keep this loopback-only: the only
    /// intended client is the reverse proxy on the same host.
    pub listen: String,
    /// SQLite database file (created and migrated on startup).
    pub database: PathBuf,
    /// PostgreSQL connection URL. When set, overrides `database`.
    pub database_url: Option<String>,
    /// Public base URL of the login portal, e.g. https://auth.example.com
    pub public_url: String,
    /// Parent domain shared by the portal and every app behind the gate.
    /// Enables the Domain= session cookie and the redirect allow-list.
    pub cookie_domain: Option<String>,
    /// Absolute session lifetime in seconds.
    pub session_ttl_secs: u64,
    /// Idle session lifetime in seconds (0 disables idle expiry).
    #[serde(default = "default_session_idle")]
    pub session_idle_secs: u64,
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
    /// OAuth/OIDC clients (MCP servers, apps) pinned in config, synced into
    /// the database at startup. Secrets come from the environment.
    #[serde(default)]
    pub clients: Vec<OAuthClient>,
    /// Mail relay for magic-link sign-in. `mode = "none"` disables sending.
    pub smtp: Option<SmtpConfig>,
    /// Offer "email me a sign-in link" (needs a working smtp relay).
    pub magic_links: Option<bool>,
    /// RFC 7591 dynamic client registration, needed by MCP clients that
    /// self-register. Default true.
    pub dynamic_registration: Option<bool>,
    /// WebAuthn/passkey sign-in. Needs cookie_domain (the RP id).
    pub passkeys: Option<bool>,
    /// Offer "email me a 6-digit code" sign-in (needs a working smtp relay).
    pub email_otp: Option<bool>,
    /// Offer "forgot password" e-mail reset links (needs a working smtp relay).
    pub password_reset: Option<bool>,
    /// Require a second factor (TOTP or passkey) for forward-auth access.
    pub require_mfa: Option<bool>,
    /// Minimum password length (default 8).
    #[serde(default = "default_password_min_length")]
    pub password_min_length: u64,
    /// Require at least one uppercase letter.
    pub password_require_upper: Option<bool>,
    /// Require at least one lowercase letter.
    pub password_require_lower: Option<bool>,
    /// Require at least one digit.
    pub password_require_digit: Option<bool>,
    /// Require at least one symbol.
    pub password_require_symbol: Option<bool>,
    /// Number of previous passwords to reject on change (0 disables).
    #[serde(default = "default_password_history")]
    pub password_history: u64,
    /// Check new passwords against the Have I Been Pwned k-anonymity API.
    pub hibp_check: Option<bool>,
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

fn default_session_idle() -> u64 {
    2 * 3600
}

fn default_password_min_length() -> u64 {
    8
}

fn default_password_history() -> u64 {
    3
}

/// A statically registered OAuth/OIDC client: one of our MCP servers, a CLI
/// tool, another web app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: String,
    pub name: String,
    /// Environment variable holding the client secret. Absent = public
    /// client (no secret; PKCE is still required).
    pub secret_env: Option<String>,
    pub redirect_uris: Vec<String>,
    /// Scopes this client may request; default "mcp".
    pub scopes: Option<Vec<String>>,
    pub allow_client_credentials: Option<bool>,
    /// May call /introspect (set on resource servers such as MCP servers).
    pub allow_introspect: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    /// e.g. "AuthMonkey <auth@example.com>"
    pub from: String,
    pub username: Option<String>,
    pub password_env: Option<String>,
    /// `tls` (465-style), `starttls` (587-style) or `plain` (local relay).
    pub mode: Option<String>,
    /// Write sign-in links to the audit log instead of sending mail. For
    /// tests and first setup only; the daemon warns loudly when set.
    pub dev_echo: Option<bool>,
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
    /// Require TOTP/passkey MFA for this host (defaults to global `require_mfa`).
    #[serde(default)]
    pub require_mfa: Option<bool>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7272".into(),
            database: PathBuf::from("authmonkey.db"),
            database_url: None,
            public_url: "http://127.0.0.1:7272".into(),
            cookie_domain: None,
            session_ttl_secs: 12 * 3600,
            session_idle_secs: default_session_idle(),
            secure_cookies: None,
            sources: Vec::new(),
            policies: Vec::new(),
            audit_retention_days: default_audit_retention(),
            clients: Vec::new(),
            smtp: None,
            magic_links: None,
            dynamic_registration: None,
            passkeys: None,
            email_otp: None,
            password_reset: None,
            require_mfa: None,
            password_min_length: default_password_min_length(),
            password_require_upper: None,
            password_require_lower: None,
            password_require_digit: None,
            password_require_symbol: None,
            password_history: default_password_history(),
            hibp_check: None,
        }
    }
}

impl Config {
    pub fn load(file: Option<&Path>) -> anyhow::Result<Self> {
        let figment = Figment::new()
            .merge(Serialized::defaults(Config::default()))
            .merge(match file {
                Some(f) => Toml::file_exact(f),
                None => Toml::file("authmonkey.toml"),
            })
            .merge(Env::prefixed("AUTHMONKEY_"));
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
        if self.session_idle_secs != 0 && self.session_idle_secs < 60 {
            anyhow::bail!("session_idle_secs must be 0 (disabled) or at least 60");
        }
        if !(8..=1024).contains(&self.password_min_length) {
            anyhow::bail!("password_min_length must be between 8 and 1024");
        }
        if self.password_history > 50 {
            anyhow::bail!("password_history must be at most 50");
        }
        if let Some(domain) = &self.cookie_domain {
            let d = domain.to_ascii_lowercase();
            let d = d.trim_start_matches('.');
            if d.is_empty() || (!is_ip_literal(d) && !d.contains('.')) || d.ends_with('.') {
                anyhow::bail!("cookie_domain must be a DNS domain like example.com");
            }
        }
        if !self.listen.contains(':') {
            anyhow::bail!("listen must be host:port");
        }
        if let Some(url) = &self.database_url
            && !url.starts_with("postgres://")
            && !url.starts_with("postgresql://")
        {
            anyhow::bail!("database_url must be a postgres:// or postgresql:// URL");
        }
        let mut seen = std::collections::HashSet::new();
        for s in &self.sources {
            if !is_slug(&s.id) {
                anyhow::bail!("source id must be 1-32 chars of [a-z0-9-]: {:?}", s.id);
            }
            if !seen.insert(s.id.clone()) {
                anyhow::bail!("duplicate source id: {}", s.id);
            }
            for g in s.default_groups.iter().flatten() {
                if !valid_group_name(g) {
                    anyhow::bail!("source {} default group is invalid: {:?}", s.id, g);
                }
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
            for g in &p.groups {
                if !valid_group_name(g) {
                    anyhow::bail!("policy for {} has an invalid group: {:?}", p.host, g);
                }
            }
        }
        for c in &self.clients {
            if !is_slug(&c.id) {
                anyhow::bail!("client id must be 1-32 chars of [a-z0-9-]: {:?}", c.id);
            }
            if c.name.trim().is_empty() {
                anyhow::bail!("client {} needs a name", c.id);
            }
            if c.redirect_uris.is_empty() {
                anyhow::bail!("client {} needs at least one redirect_uri", c.id);
            }
            for uri in &c.redirect_uris {
                let loopback = is_loopback_uri(uri);
                if !uri.starts_with("https://") && !loopback {
                    anyhow::bail!(
                        "client {} redirect_uri must be https (or loopback http): {uri}",
                        c.id
                    );
                }
                if uri.contains('#') || uri.chars().any(char::is_control) {
                    anyhow::bail!("client {} redirect_uri is malformed: {uri}", c.id);
                }
            }
        }
        if let Some(smtp) = &self.smtp {
            if smtp.host.trim().is_empty() && smtp.mode.as_deref() != Some("none") {
                anyhow::bail!("smtp.host is required");
            }
            if !matches!(
                smtp.mode.as_deref().unwrap_or("plain"),
                "tls" | "starttls" | "plain" | "none"
            ) {
                anyhow::bail!("smtp.mode must be tls, starttls, plain or none");
            }
            if smtp.from.trim().is_empty() {
                anyhow::bail!("smtp.from is required");
            }
        }
        if self.magic_links == Some(true) && !self.magic_enabled() {
            anyhow::bail!("magic_links requires [smtp] with mode != \"none\"");
        }
        if self.email_otp == Some(true) && !self.email_otp_enabled() {
            anyhow::bail!("email_otp requires [smtp] with mode != \"none\"");
        }
        if self.password_reset == Some(true) && !self.password_reset_enabled() {
            anyhow::bail!("password_reset requires [smtp] with mode != \"none\"");
        }
        if self.passkeys == Some(true) && !self.passkeys_enabled() {
            anyhow::bail!(
                "passkeys requires a DNS cookie_domain (an IP literal cannot be an RP id)"
            );
        }
        Ok(())
    }

    pub fn source(&self, id: &str) -> Option<&OAuthSource> {
        self.sources.iter().find(|s| s.id == id)
    }

    /// Policy for a proxy host (port stripped, case-insensitive).
    pub fn policy_for(&self, host: &str) -> Option<&Policy> {
        let host = host.split(':').next().unwrap_or("").to_ascii_lowercase();
        self.policies
            .iter()
            .find(|p| p.host.eq_ignore_ascii_case(&host))
    }

    pub fn magic_enabled(&self) -> bool {
        self.magic_links.unwrap_or(false)
            && self
                .smtp
                .as_ref()
                .is_some_and(|s| s.mode.as_deref() != Some("none"))
    }

    /// True when `s` is an IP literal. Never a valid cookie `Domain`
    /// attribute nor a WebAuthn RP id, but fine for `rd` validation.
    pub fn passkeys_enabled(&self) -> bool {
        self.passkeys.unwrap_or(false) && self.cookie_domain().is_some_and(|d| !is_ip_literal(d))
    }

    pub fn email_otp_enabled(&self) -> bool {
        self.email_otp.unwrap_or(false)
            && self
                .smtp
                .as_ref()
                .is_some_and(|s| s.mode.as_deref() != Some("none"))
    }

    pub fn password_reset_enabled(&self) -> bool {
        self.password_reset.unwrap_or(false)
            && self
                .smtp
                .as_ref()
                .is_some_and(|s| s.mode.as_deref() != Some("none"))
    }

    pub fn dcr_enabled(&self) -> bool {
        self.dynamic_registration.unwrap_or(true)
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
            "__Secure-am_session"
        } else {
            "am_session"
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

    pub fn session_idle_secs(&self) -> i64 {
        self.session_idle_secs as i64
    }

    pub fn mfa_required(&self) -> bool {
        self.require_mfa.unwrap_or(false)
    }

    pub fn password_history_limit(&self) -> i64 {
        self.password_history as i64
    }

    pub fn hibp_enabled(&self) -> bool {
        self.hibp_check.unwrap_or(false)
    }
}

/// True when `s` is an IPv4/IPv6 literal. Browsers reject such a cookie
/// `Domain` attribute and WebAuthn needs a real domain as RP id, but it is
/// still the right value for `rd` (return-to) validation on IP-only hosts.
pub fn is_ip_literal(s: &str) -> bool {
    s.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok()
}

/// Group names end up in identity headers and TOML, so keep them boring.
pub fn valid_group_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Usernames are stored lowercase so login lookups are unambiguous.
pub fn valid_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// True for an http:// URL whose host is exactly localhost/127.0.0.1/[::1].
/// A plain `starts_with("http://localhost")` would wrongly accept
/// `http://localhost.evil.com/`.
pub fn is_loopback_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("http://") else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return false;
        };
        &authority[..=close]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]"
    )
}
