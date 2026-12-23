use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Constant-time string comparison.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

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

/// HMAC-SHA256, used to sign stateless cookies (pending TOTP, OAuth state).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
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

/// Verify a TOTP code against the current step and one step of clock skew,
/// returning the matched 30-second step (for replay tracking).
pub fn totp_match(secret_b32: &str, code: &str, now: i64) -> Option<u64> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let counter = (now as u64) / 30;
    for step in [counter, counter.wrapping_sub(1), counter + 1] {
        if let Some(expected) = totp_at(secret_b32, step)
            && bool::from(expected.as_bytes().ct_eq(trimmed.as_bytes()))
        {
            return Some(step);
        }
    }
    None
}

/// Verify a TOTP code against the current step and one step of clock skew.
pub fn totp_verify(secret_b32: &str, code: &str, now: i64) -> bool {
    totp_match(secret_b32, code, now).is_some()
}

/// Normalize a human-entered recovery code and hash it for storage.
pub fn recovery_code_hash(input: &str) -> Option<String> {
    let normalized: String = input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if normalized.len() != 16 {
        return None;
    }
    Some(hex(&Sha256::digest(normalized.as_bytes())))
}

/// Generate one formatted recovery code: `xxxx-xxxx-xxxx-xxxx` (64 random bits).
pub fn recovery_code() -> Option<String> {
    let raw = hex(&random_token().ok()?);
    Some(format!(
        "{}-{}-{}-{}",
        &raw[0..4],
        &raw[4..8],
        &raw[8..12],
        &raw[12..16]
    ))
}

// ---- Ed25519 JWT (EdDSA) ----

fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn signing_key(seed_hex: &str) -> Option<SigningKey> {
    let seed: [u8; 32] = unhex(seed_hex)?.try_into().ok()?;
    Some(SigningKey::from_bytes(&seed))
}

/// Key id for the JWKS entry: hex-encoded SHA-256 of the Ed25519 public key.
pub fn jwt_kid(seed_hex: &str) -> Option<String> {
    Some(hex(&Sha256::digest(
        signing_key(seed_hex)?.verifying_key().as_bytes(),
    )))
}

/// JWK `x` member: base64url of the raw 32-byte public key.
pub fn jwt_jwk_x(seed_hex: &str) -> Option<String> {
    Some(b64url(signing_key(seed_hex)?.verifying_key().as_bytes()))
}

/// Sign `claims` as a compact EdDSA JWT with the given hex seed.
pub fn jwt_sign(seed_hex: &str, claims: &serde_json::Value) -> Option<String> {
    jwt_sign_with_typ(seed_hex, "JWT", claims)
}

/// Sign `claims` as a compact EdDSA JWT with an explicit `typ` header
/// (e.g. `"at+jwt"` for RFC 9068 access tokens, `"JWT"` for ID tokens and Access assertions).
pub fn jwt_sign_with_typ(seed_hex: &str, typ: &str, claims: &serde_json::Value) -> Option<String> {
    let sk = signing_key(seed_hex)?;
    let header = serde_json::json!({"alg": "EdDSA", "typ": typ, "kid": jwt_kid(seed_hex)?});
    let input = format!(
        "{}.{}",
        b64url(serde_json::to_vec(&header).ok()?.as_slice()),
        b64url(serde_json::to_vec(claims).ok()?.as_slice())
    );
    Some(format!(
        "{}.{}",
        input,
        b64url(sk.sign(input.as_bytes()).to_bytes().as_slice())
    ))
}

/// Verify signature and shape of a compact JWT; returns the claims.
pub fn jwt_verify(seed_hex: &str, token: &str) -> Option<serde_json::Value> {
    let mut parts = token.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let sk = signing_key(seed_hex)?;
    let sig: [u8; 64] = URL_SAFE_NO_PAD.decode(s).ok()?.try_into().ok()?;
    sk.verifying_key()
        .verify(format!("{h}.{p}").as_bytes(), &Signature::from_bytes(&sig))
        .ok()?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()
}
