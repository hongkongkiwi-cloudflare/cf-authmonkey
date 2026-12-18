use crate::config::Config;
use crate::crypto;
use crate::store::{Store, UserAuth};

/// Validate password shape (length + configured character classes).
pub fn validate_format(cfg: &Config, password: &str) -> Result<(), String> {
    if password.len() < cfg.password_min_length as usize {
        return Err(format!(
            "Password must be at least {} characters.",
            cfg.password_min_length
        ));
    }
    if password.len() > 1024 {
        return Err("Password must be at most 1024 characters.".into());
    }
    if cfg.password_require_upper.unwrap_or(false)
        && !password.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err("Password must include an uppercase letter.".into());
    }
    if cfg.password_require_lower.unwrap_or(false)
        && !password.bytes().any(|b| b.is_ascii_lowercase())
    {
        return Err("Password must include a lowercase letter.".into());
    }
    if cfg.password_require_digit.unwrap_or(false) && !password.bytes().any(|b| b.is_ascii_digit())
    {
        return Err("Password must include a digit.".into());
    }
    if cfg.password_require_symbol.unwrap_or(false)
        && !password.bytes().any(|b| !b.is_ascii_alphanumeric())
    {
        return Err("Password must include a symbol.".into());
    }
    Ok(())
}

/// True when `password` matches the current password or one in history.
pub fn is_reused(store: &Store, cfg: &Config, user: &UserAuth, password: &str) -> bool {
    let limit = cfg.password_history_limit();
    if limit <= 0 {
        return false;
    }
    if !user.password_hash.is_empty()
        && crypto::verify_password(password.as_bytes(), &user.password_hash)
    {
        return true;
    }
    if let Ok(hashes) = store.password_history_hashes(user.id, limit) {
        for h in hashes {
            if crypto::verify_password(password.as_bytes(), &h) {
                return true;
            }
        }
    }
    false
}

/// Query the Have I Been Pwned range API (k-anonymity: only a 5-char SHA-1
/// prefix leaves the host). Returns true when the password has been breached.
pub fn hibp_breached(password: &str) -> anyhow::Result<bool> {
    use sha1::{Digest, Sha1};
    let digest = Sha1::digest(password.as_bytes());
    let hex = crypto::hex(&digest).to_uppercase();
    if hex.len() < 6 {
        return Ok(false);
    }
    let (prefix, suffix) = hex.split_at(5);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(5))
        .timeout_read(std::time::Duration::from_secs(5))
        .timeout_write(std::time::Duration::from_secs(5))
        .build();
    let resp = agent
        .get(&format!("https://api.pwnedpasswords.com/range/{prefix}"))
        .set("Add-Padding", "true")
        .set("User-Agent", "authmonkey")
        .call()?;
    let body = resp.into_string()?;
    Ok(body.lines().any(|line| {
        let mut parts = line.splitn(2, ':');
        let Some(h) = parts.next() else {
            return false;
        };
        if !h.trim().eq_ignore_ascii_case(suffix) {
            return false;
        }
        parts
            .next()
            .and_then(|c| c.trim().parse::<u64>().ok())
            .unwrap_or(0)
            > 0
    }))
}

/// Synchronous password policy check (format, history, optional HIBP).
pub fn validate_sync(
    cfg: &Config,
    store: &Store,
    user: Option<&UserAuth>,
    password: &str,
) -> Result<(), String> {
    validate_format(cfg, password)?;
    if let Some(user) = user
        && !user.password_hash.is_empty()
        && is_reused(store, cfg, user, password)
    {
        return Err("Password was used recently; choose a different password.".into());
    }
    if cfg.hibp_enabled() {
        match hibp_breached(password) {
            Ok(true) => {
                return Err("Password appears in known data breaches; choose another.".into());
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "HIBP check failed; continuing without breach check");
            }
        }
    }
    Ok(())
}
