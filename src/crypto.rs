use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};

/// OWASP-recommended Argon2id parameters: 19 MiB of memory, 2 iterations, 1 lane.
const ARGON_M_KIB: u32 = 19_456;
const ARGON_T_COST: u32 = 2;
const ARGON_P_LANES: u32 = 1;

/// Hash a password with Argon2id and a random salt. Returns the PHC string
/// that is stored in the users table.
pub fn hash_password(password: &[u8]) -> anyhow::Result<String> {
    let params = Params::new(ARGON_M_KIB, ARGON_T_COST, ARGON_P_LANES, None)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    Ok(argon.hash_password(password)?.to_string())
}

/// Verify a password against a PHC string. Returns false on any error, so a
/// corrupted hash never authenticates.
pub fn verify_password(password: &[u8], phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default().verify_password(password, &parsed).is_ok()
}

/// 32 random bytes from the operating system CSPRNG.
pub fn random_token() -> anyhow::Result<[u8; 32]> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf)?;
    Ok(buf)
}

/// SHA-256 of a session token. Only this digest is stored, so a database
/// leak does not yield usable cookies.
pub fn token_hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect()
}
