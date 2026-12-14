use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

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

const B32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32, no padding — the format authenticator apps accept.
pub fn base32(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(5) {
        let mut bits: u64 = 0;
        let mut len: u32 = 0;
        for &b in chunk {
            bits = (bits << 8) | b as u64;
            len += 8;
        }
        while len >= 5 {
            len -= 5;
            out.push(B32_ALPHABET[(bits >> len) as usize & 31] as char);
        }
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut len: u32 = 0;
    let mut out = Vec::new();
    for c in s.chars() {
        let v = c.to_ascii_uppercase();
        let idx = B32_ALPHABET.iter().position(|&a| a == v as u8)? as u64;
        bits = (bits << 5) | idx;
        len += 5;
        if len >= 8 {
            len -= 8;
            out.push((bits >> len) as u8);
        }
    }
    Some(out)
}

/// RFC 6238 TOTP (SHA-1, 6 digits) for a given 30-second counter.
pub fn totp_at(secret_b32: &str, counter: u64) -> Option<String> {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let key = base32_decode(secret_b32)?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
    mac.update(&counter.to_be_bytes());
    let hs = mac.finalize().into_bytes();
    let off = (hs[19] & 0x0f) as usize;
    let bin = ((hs[off] as u32 & 0x7f) << 24)
        | (hs[off + 1] as u32) << 16
        | (hs[off + 2] as u32) << 8
        | hs[off + 3] as u32;
    Some(format!("{:06}", bin % 1_000_000))
}

/// Verify a TOTP code against the current step and one step of clock skew.
pub fn totp_verify(secret_b32: &str, code: &str, now: i64) -> bool {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let counter = (now as u64) / 30;
    for step in [counter, counter.wrapping_sub(1), counter + 1] {
        if let Some(expected) = totp_at(secret_b32, step)
            && bool::from(expected.as_bytes().ct_eq(trimmed.as_bytes()))
        {
            return true;
        }
    }
    false
}
