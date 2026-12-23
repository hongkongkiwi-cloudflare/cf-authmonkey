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
    /// Database connection URL (`postgres://`, `postgresql://`, `mysql://`, or `d1://`).
    /// When set, overrides `database` (SQLite path).
    pub database_url: Option<String>,
    /// Optional Cloudflare D1 REST API configuration (alternative to `d1://` URL).
    #[serde(default)]
    pub d1: Option<D1Config>,
    /// Optional distributed cache/throttle backend (Redis or Cloudflare KV).
    #[serde(default)]
    pub cache: Option<CacheConfig>,
    /// Global edge security controls: country allow/deny lists, IP allow/deny lists,
    /// Cloudflare Turnstile CAPTCHA, and proxy header trust.
    #[serde(default)]
    pub security: SecurityConfig,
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
    /// OIDC subject type: `"public"` (default) or `"pairwise"`.
    #[serde(default)]
    pub subject_type: Option<String>,
    /// Optional OIDC Back-Channel Logout 1.0 URI notified on user logout.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
}

/// Cloudflare D1 REST API configuration for running AuthMonkey against D1
/// from a standalone container or edge environment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct D1Config {
    pub account_id: String,
    pub database_id: String,
    /// Environment variable holding the Cloudflare API token (default: `CLOUDFLARE_API_TOKEN`).
    pub api_token_env: Option<String>,
    /// Optional API base URL override (for testing/local emulation).
    pub api_base: Option<String>,
}

/// Distributed cache / rate-limit store (Redis or Cloudflare Workers KV).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CacheConfig {
    /// Redis connection URL (`redis://` or `rediss://`).
    pub redis_url: Option<String>,
    /// Cloudflare KV account ID (used with `kv_namespace_id`).
    pub kv_account_id: Option<String>,
    /// Cloudflare KV namespace ID.
    pub kv_namespace_id: Option<String>,
    /// Environment variable holding the Cloudflare API token (default: `CLOUDFLARE_API_TOKEN`).
    pub kv_api_token_env: Option<String>,
    /// Optional KV API base URL override (for testing).
    pub kv_api_base: Option<String>,
    /// Optional key prefix (default: `"authmonkey:"`).
    pub key_prefix: Option<String>,
}

/// Optional Cloudflare Turnstile bot protection on login / magic-link / OTP / password-reset forms.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnstileConfig {
    /// Enable Turnstile verification on auth forms (defaults to true when `site_key` is set).
    pub enabled: Option<bool>,
    /// Public Turnstile site key rendered in the widget.
    pub site_key: String,
    /// Environment variable holding the Turnstile secret key (default: `AUTHMONKEY_TURNSTILE_SECRET`).
    pub secret_key_env: Option<String>,
    /// Optional verification endpoint override (defaults to `https://challenges.cloudflare.com/turnstile/v0/siteverify`).
    pub verify_url: Option<String>,
}

impl TurnstileConfig {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(!self.site_key.trim().is_empty()) && !self.site_key.trim().is_empty()
    }
    pub fn secret_env_name(&self) -> &str {
        self.secret_key_env
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("AUTHMONKEY_TURNSTILE_SECRET")
    }
    pub fn effective_verify_url(&self) -> &str {
        self.verify_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("https://challenges.cloudflare.com/turnstile/v0/siteverify")
    }
}

/// Global security controls applied at the HTTP boundary (country geo-fencing,
/// IP allow/deny lists, Turnstile CAPTCHA, and mTLS header name).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// ISO 3166-1 alpha-2 country codes allowed (e.g. `["US", "HK", "SG"]`).
    /// When non-empty, requests from any other country (or unknown country) are blocked with 403.
    pub country_allowlist: Vec<String>,
    /// ISO 3166-1 alpha-2 country codes denied (e.g. `["KP", "IR"]`). Checked before allowlist.
    pub country_denylist: Vec<String>,
    /// CIDR ranges or exact IPs allowed globally. When non-empty, other IPs are blocked with 403.
    pub ip_allowlist: Vec<String>,
    /// CIDR ranges or exact IPs denied globally. Checked before allowlist.
    pub ip_denylist: Vec<String>,
    /// Paths exempt from global IP/country blocking (defaults to `["/healthz", "/livez", "/readyz"]`).
    pub bypass_paths: Vec<String>,
    /// Trust `CF-Connecting-IP` and `CF-IPCountry` headers (default: true).
    pub trust_cf_headers: Option<bool>,
    /// Optional list of trusted reverse-proxy CIDRs (documentation & validation).
    pub trusted_proxies: Vec<String>,
    /// Optional header containing verified mTLS client cert Common Name (default: `X-SSL-Client-CN`).
    pub mtls_cn_header: Option<String>,
    /// Optional Cloudflare Turnstile CAPTCHA configuration.
    pub turnstile: Option<TurnstileConfig>,
}

impl SecurityConfig {
    pub fn trust_cf_headers(&self) -> bool {
        self.trust_cf_headers.unwrap_or(true)
    }

    pub fn mtls_header(&self) -> &str {
        self.mtls_cn_header
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("x-ssl-client-cn")
    }

    pub fn turnstile_enabled(&self) -> bool {
        self.turnstile.as_ref().is_some_and(|t| t.is_enabled())
    }

    pub fn turnstile_site_key(&self) -> &str {
        self.turnstile
            .as_ref()
            .filter(|t| t.is_enabled())
            .map(|t| t.site_key.as_str())
            .unwrap_or("")
    }

    pub fn is_bypass_path(&self, path: &str) -> bool {
        if matches!(path, "/healthz" | "/livez" | "/readyz") {
            return true;
        }
        self.bypass_paths.iter().any(|p| {
            let p = p.trim_end_matches('/');
            if p.is_empty() {
                return false;
            }
            path == p
                || path
                    .strip_prefix(p)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Evaluate global IP & country allow/deny lists. Returns `Ok(())` if allowed,
    /// or `Err(reason)` with a short audit reason if blocked.
    pub fn check_access(&self, ip: &str, country: &str) -> Result<(), &'static str> {
        if !self.ip_denylist.is_empty()
            && !ip.is_empty()
            && self.ip_denylist.iter().any(|c| cidr_matches(c, ip))
        {
            return Err("ip_denylisted");
        }
        if !self.ip_allowlist.is_empty()
            && (ip.is_empty() || !self.ip_allowlist.iter().any(|c| cidr_matches(c, ip)))
        {
            return Err("ip_not_allowlisted");
        }
        let cc = country.trim().to_ascii_uppercase();
        if !self.country_denylist.is_empty()
            && !cc.is_empty()
            && self
                .country_denylist
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&cc))
        {
            return Err("country_denylisted");
        }
        if !self.country_allowlist.is_empty()
            && (cc.is_empty()
                || !self
                    .country_allowlist
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&cc)))
        {
            return Err("country_not_allowlisted");
        }
        Ok(())
    }
}

pub fn valid_country_code(code: &str) -> bool {
    let c = code.trim();
    c.eq_ignore_ascii_case("T1") || (c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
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
    /// Upstream userinfo claim containing groups (default: `"groups"`).
    #[serde(default)]
    pub groups_claim: Option<String>,
    /// Map upstream group names to local AuthMonkey group names.
    #[serde(default)]
    pub group_map: std::collections::BTreeMap<String, String>,
}

/// A Cloudflare Access-style rule block used inside `include`, `require`, or `exclude`.
/// Within a single rule, all populated conditions are OR'd (like CF Access rule selectors);
/// across `require` rules all must match, across `include` rules at least one must match,
/// and across `exclude` rules none may match.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyRule {
    /// Matches any authenticated principal (user or service token).
    pub everyone: bool,
    /// Matches if the user belongs to any of these groups.
    pub groups: Vec<String>,
    /// Matches if the user's email matches any of these (case-insensitive).
    pub emails: Vec<String>,
    /// Matches if the user's email domain matches any of these (case-insensitive, e.g. `"example.com"`).
    pub email_domains: Vec<String>,
    /// Matches if the client IP falls within any of these CIDR ranges or exact IPs.
    pub cidrs: Vec<String>,
    /// Matches if the client country (`CF-IPCountry` / `X-Country-Code`) matches any of these ISO-3166-1 alpha-2 codes.
    pub countries: Vec<String>,
    /// Matches if the verified mTLS client certificate Common Name matches any of these values.
    pub mtls_cn: Vec<String>,
    /// Matches if authenticated via a service token whose `client_id` is listed here.
    pub service_tokens: Vec<String>,
    /// Matches if authenticated via any valid service token.
    pub any_service_token: bool,
}

fn default_policy_action() -> String {
    "allow".into()
}

/// Access policy for a host (exact or `*.domain.tld`) and optional path prefixes.
/// Backwards-compatible with legacy `{ host, groups, require_mfa }` TOML entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub host: String,
    /// Optional path prefixes (e.g. `["/api/public", "/health"]`). Empty matches all paths.
    #[serde(default)]
    pub paths: Vec<String>,
    /// `"allow"` (default), `"bypass"` (skip authentication), or `"block"` (always 403).
    #[serde(default = "default_policy_action")]
    pub action: String,
    /// Legacy shorthand: treated as an `include` group rule when `include` is empty.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Cloudflare Access-style Include rules (OR: at least one must match).
    #[serde(default)]
    pub include: Vec<PolicyRule>,
    /// Cloudflare Access-style Require rules (AND: every rule must match).
    #[serde(default)]
    pub require: Vec<PolicyRule>,
    /// Cloudflare Access-style Exclude rules (NOT: if any matches, access is denied).
    #[serde(default)]
    pub exclude: Vec<PolicyRule>,
    /// Require TOTP/passkey MFA for this host (defaults to global `require_mfa`).
    #[serde(default)]
    pub require_mfa: Option<bool>,
    /// Per-application session duration in seconds (forces re-auth if session is older).
    #[serde(default)]
    pub session_duration_secs: Option<u64>,
    /// Bypass authentication for CORS preflight `OPTIONS` requests.
    #[serde(default)]
    pub cors_preflight_bypass: Option<bool>,
    /// Optional Cloudflare Access Application Audience (`aud`) tag. Defaults to SHA-256 of `host`.
    #[serde(default)]
    pub aud: Option<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            host: String::new(),
            paths: Vec::new(),
            action: default_policy_action(),
            groups: Vec::new(),
            include: Vec::new(),
            require: Vec::new(),
            exclude: Vec::new(),
            require_mfa: None,
            session_duration_secs: None,
            cors_preflight_bypass: None,
            aud: None,
        }
    }
}

/// Caller context evaluated against a `Policy` during `/api/verify`.
pub struct AccessContext<'a> {
    pub groups: &'a [String],
    pub email: &'a str,
    pub client_ip: &'a str,
    pub country: &'a str,
    pub mtls_cn: Option<&'a str>,
    pub service_token_id: Option<&'a str>,
}

impl PolicyRule {
    pub fn matches(&self, ctx: &AccessContext<'_>) -> bool {
        if self.everyone {
            return true;
        }
        if self.any_service_token && ctx.service_token_id.is_some() {
            return true;
        }
        if let Some(st_id) = ctx.service_token_id
            && self.service_tokens.iter().any(|s| s == st_id)
        {
            return true;
        }
        if !self.groups.is_empty()
            && self
                .groups
                .iter()
                .any(|g| ctx.groups.iter().any(|ug| ug.eq_ignore_ascii_case(g)))
        {
            return true;
        }
        if !ctx.email.is_empty() {
            if self
                .emails
                .iter()
                .any(|e| e.eq_ignore_ascii_case(ctx.email))
            {
                return true;
            }
            if let Some((_, domain)) = ctx.email.rsplit_once('@')
                && self
                    .email_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(domain))
            {
                return true;
            }
        }
        if !ctx.client_ip.is_empty() && self.cidrs.iter().any(|c| cidr_matches(c, ctx.client_ip)) {
            return true;
        }
        if !ctx.country.is_empty()
            && self
                .countries
                .iter()
                .any(|c| c.eq_ignore_ascii_case(ctx.country))
        {
            return true;
        }
        if let Some(cn) = ctx.mtls_cn
            && !cn.is_empty()
            && self.mtls_cn.iter().any(|m| m.eq_ignore_ascii_case(cn))
        {
            return true;
        }
        false
    }
}

impl Policy {
    pub fn effective_aud(&self) -> String {
        if let Some(a) = self.aud.as_deref().filter(|s| !s.trim().is_empty()) {
            return a.to_string();
        }
        crate::crypto::hex(&crate::crypto::token_hash(
            self.host.to_ascii_lowercase().as_bytes(),
        ))
    }

    /// Evaluate Cloudflare Access Include / Require / Exclude semantics.
    pub fn evaluate(&self, ctx: &AccessContext<'_>) -> bool {
        if self.exclude.iter().any(|r| r.matches(ctx)) {
            return false;
        }
        if !self.require.iter().all(|r| r.matches(ctx)) {
            return false;
        }
        if !self.include.is_empty() {
            return self.include.iter().any(|r| r.matches(ctx));
        }
        if !self.groups.is_empty() {
            // Legacy shorthand: requires user to be in one of `groups`.
            return self
                .groups
                .iter()
                .any(|g| ctx.groups.iter().any(|ug| ug.eq_ignore_ascii_case(g)));
        }
        true
    }
}

/// Validate a CIDR range (e.g. `"10.0.0.0/8"`, `"2001:db8::/32"`) or exact IP literal.
pub fn valid_cidr(s: &str) -> bool {
    parse_cidr(s).is_some()
}

fn parse_cidr(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let s = s.trim();
    if let Some((ip_s, prefix_s)) = s.split_once('/') {
        let ip: std::net::IpAddr = ip_s.parse().ok()?;
        let prefix: u8 = prefix_s.parse().ok()?;
        let max = match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return None;
        }
        Some((ip, prefix))
    } else {
        let ip: std::net::IpAddr = s.parse().ok()?;
        let max = match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        Some((ip, max))
    }
}

/// Check whether `ip_str` falls within `cidr` (IPv4 or IPv6).
pub fn cidr_matches(cidr: &str, ip_str: &str) -> bool {
    let Some((net, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    let Ok(ip) = ip_str.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    match (net, ip) {
        (std::net::IpAddr::V4(n), std::net::IpAddr::V4(a)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (std::net::IpAddr::V6(n), std::net::IpAddr::V6(a)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

fn host_match_rank(pattern: &str, host: &str) -> Option<usize> {
    let pat = pattern.to_ascii_lowercase();
    if pat == host {
        return Some(2);
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        // Matches `sub.example.com` (and deeper) for `*.example.com`, not bare `example.com`.
        if host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        {
            return Some(1);
        }
    }
    None
}

fn path_match_specificity(paths: &[String], req_path: &str) -> Option<usize> {
    if paths.is_empty() {
        return Some(0);
    }
    let clean_path = req_path.split('?').next().unwrap_or(req_path);
    let mut best: Option<usize> = None;
    for raw in paths {
        let p = raw.trim();
        let matched = if let Some(prefix) = p.strip_suffix('*') {
            clean_path.starts_with(prefix)
        } else if p == "/" {
            true
        } else {
            clean_path == p
                || (clean_path.starts_with(p) && clean_path.as_bytes().get(p.len()) == Some(&b'/'))
        };
        if matched {
            let len = p.len();
            best = Some(best.map_or(len, |b| b.max(len)));
        }
    }
    best
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7272".into(),
            database: PathBuf::from("authmonkey.db"),
            database_url: None,
            d1: None,
            cache: None,
            security: SecurityConfig::default(),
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
            .merge(Env::prefixed("AUTHMONKEY_").split("__"));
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
            && !url.starts_with("mysql://")
            && !url.starts_with("d1://")
        {
            anyhow::bail!(
                "database_url must be a postgres://, postgresql://, mysql://, or d1:// URL"
            );
        }
        for c in self
            .security
            .ip_allowlist
            .iter()
            .chain(&self.security.ip_denylist)
        {
            if !valid_cidr(c) {
                anyhow::bail!("security IP list contains invalid CIDR: {:?}", c);
            }
        }
        for cc in self
            .security
            .country_allowlist
            .iter()
            .chain(&self.security.country_denylist)
        {
            if !valid_country_code(cc) {
                anyhow::bail!(
                    "security country list contains invalid ISO-3166-1 alpha-2 code: {:?}",
                    cc
                );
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
            let valid_host = if let Some(suffix) = host.strip_prefix("*.") {
                !suffix.is_empty() && suffix.contains('.') && !suffix.contains('*')
            } else {
                !host.is_empty() && host.contains('.') && !host.contains('*')
            };
            if !valid_host {
                anyhow::bail!(
                    "policy host must be a DNS name or *.domain, got {:?}",
                    p.host
                );
            }
            if !matches!(p.action.as_str(), "allow" | "bypass" | "block") {
                anyhow::bail!(
                    "policy for {} has invalid action {:?} (expected allow, bypass, or block)",
                    p.host,
                    p.action
                );
            }
            if p.action == "allow" && p.groups.is_empty() && p.include.is_empty() {
                anyhow::bail!(
                    "policy for {} needs at least one group or include rule",
                    p.host
                );
            }
            for g in &p.groups {
                if !valid_group_name(g) {
                    anyhow::bail!("policy for {} has an invalid group: {:?}", p.host, g);
                }
            }
            for rule in p.include.iter().chain(&p.require).chain(&p.exclude) {
                for g in &rule.groups {
                    if !valid_group_name(g) {
                        anyhow::bail!("policy for {} has an invalid group: {:?}", p.host, g);
                    }
                }
                for c in &rule.cidrs {
                    if !valid_cidr(c) {
                        anyhow::bail!("policy for {} has an invalid CIDR: {:?}", p.host, c);
                    }
                }
                for cc in &rule.countries {
                    if !valid_country_code(cc) {
                        anyhow::bail!(
                            "policy for {} has an invalid country code: {:?}",
                            p.host,
                            cc
                        );
                    }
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
        self.policy_for_request(host, "/")
    }

    /// Best matching policy for `(host, path)`: exact host beats wildcard `*.domain`,
    /// then longest matching path prefix wins.
    pub fn policy_for_request(&self, host: &str, path: &str) -> Option<&Policy> {
        let host = host.split(':').next().unwrap_or("").to_ascii_lowercase();
        let mut best: Option<((usize, usize), &Policy)> = None;
        for p in &self.policies {
            let Some(h_rank) = host_match_rank(&p.host, &host) else {
                continue;
            };
            let Some(p_spec) = path_match_specificity(&p.paths, path) else {
                continue;
            };
            let score = (h_rank, p_spec);
            if best.is_none_or(|(b_score, _)| score > b_score) {
                best = Some((score, p));
            }
        }
        best.map(|(_, p)| p)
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
