#![allow(clippy::needless_question_mark)]

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use serde::Serialize;

use crate::backend::{Connection, OptionalExt};
use crate::config::Config;
use crate::crypto;
use crate::db;
use crate::params;

/// Failed attempts within this window count towards a lockout.
pub const THROTTLE_WINDOW_SECS: i64 = 900;
/// Number of failed attempts before lockouts start.
pub const THROTTLE_THRESHOLD: i64 = 5;
const THROTTLE_LOCK_BASE_SECS: i64 = 15;
const THROTTLE_LOCK_MAX_SECS: i64 = 900;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(String),
    #[error("no rows returned")]
    NoRows,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
    #[error("username already exists")]
    UsernameTaken,
    #[error("email address already exists")]
    EmailTaken,
}

#[derive(Debug, Clone)]
pub struct UserAuth {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub display_name: String,
    pub email: String,
    pub email_verified: bool,
    pub enabled: bool,
    pub totp_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub groups: Vec<String>,
    /// True when the account has TOTP enabled or at least one passkey.
    pub mfa_enabled: bool,
    pub impersonator: String,
    pub ip: String,
    pub user_agent: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserRow {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub enabled: bool,
    pub totp_enabled: bool,
    pub mfa_enabled: bool,
    pub created_at: i64,
    pub groups: Vec<String>,
}

/// One audit event row: (id, ts, event, username, remote, detail).
pub type AuditRow = (i64, i64, String, String, String, String);

fn backoff_secs_limit(fail_count: i64, threshold: i64, base: i64, max: i64) -> i64 {
    let exp = (fail_count - threshold).clamp(0, 6) as u32;
    (base * (1i64 << exp)).min(max)
}

fn is_unique_violation(e: &StoreError) -> bool {
    let s = e.to_string().to_lowercase();
    s.contains("unique") || s.contains("duplicate key") || s.contains("duplicate entry")
}

/// All state lives in the selected database behind one mutex. Statements are
/// short, and the only slow work (Argon2) runs outside the lock, so blocking
/// the executor briefly is fine at this scale. The guard is !Send, so the
/// compiler refuses to hold it across an await point.
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Mutex::new(db::open(path)?),
        })
    }

    pub fn open_postgres(url: &str) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Mutex::new(db::open_postgres(url)?),
        })
    }

    pub fn open_mysql(url: &str) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Mutex::new(db::open_mysql(url)?),
        })
    }

    pub fn open_d1(
        account_id: &str,
        database_id: &str,
        api_token: &str,
        api_base: &str,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Mutex::new(db::open_d1(account_id, database_id, api_token, api_base)?),
        })
    }

    pub fn from_config(cfg: &Config) -> Result<Self, StoreError> {
        if let Some(d1) = &cfg.d1 {
            let token_env = d1
                .api_token_env
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("CLOUDFLARE_API_TOKEN");
            let token = std::env::var(token_env).map_err(|_| {
                StoreError::Other(anyhow::anyhow!(
                    "Cloudflare D1 configured but env var {token_env} is not set"
                ))
            })?;
            let api_base = d1
                .api_base
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://api.cloudflare.com/client/v4");
            return Self::open_d1(&d1.account_id, &d1.database_id, &token, api_base);
        }
        if let Some(url) = cfg.database_url.as_deref().filter(|u| !u.is_empty()) {
            if url.starts_with("mysql://") {
                return Self::open_mysql(url);
            }
            if let Some(rest) = url.strip_prefix("d1://") {
                let Some((account_id, database_id)) = rest.split_once('/') else {
                    return Err(StoreError::Other(anyhow::anyhow!(
                        "d1:// URL must be formatted as d1://<account_id>/<database_id>"
                    )));
                };
                let token = std::env::var("CLOUDFLARE_API_TOKEN").map_err(|_| {
                    StoreError::Other(anyhow::anyhow!(
                        "d1:// database_url requires CLOUDFLARE_API_TOKEN env var"
                    ))
                })?;
                return Self::open_d1(
                    account_id,
                    database_id,
                    &token,
                    "https://api.cloudflare.com/client/v4",
                );
            }
            return Self::open_postgres(url);
        }
        Self::open(&cfg.database)
    }

    pub fn backend_name(&self) -> &'static str {
        self.conn().backend_name()
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("store lock poisoned")
    }

    pub fn ping(&self) -> Result<(), StoreError> {
        self.conn().query_row("SELECT 1", [], |_| Ok(()))?;
        Ok(())
    }

    // ---- users ----

    pub fn create_user(
        &self,
        username: &str,
        password_hash: &str,
        display_name: &str,
        email: &str,
    ) -> Result<i64, StoreError> {
        let now = crate::now();
        let conn = self.conn();
        if !email.trim().is_empty() && Self::email_in_use_conn(&conn, email, None)? {
            return Err(StoreError::EmailTaken);
        }
        let res = conn.query_row(
            "INSERT INTO users (username, password_hash, display_name, email, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5) RETURNING id",
            params![username, password_hash, display_name, email, now],
            |r| r.get::<i64>(0),
        );
        match res {
            Ok(id) => Ok(id),
            Err(e) if is_unique_violation(&e) => Err(StoreError::UsernameTaken),
            Err(e) => Err(e),
        }
    }

    fn email_in_use_conn(
        conn: &Connection,
        email: &str,
        exclude_username: Option<&str>,
    ) -> Result<bool, StoreError> {
        let count: i64 = if let Some(exclude) = exclude_username {
            conn.query_row(
                "SELECT COUNT(*) FROM users
                 WHERE email != '' AND lower(email) = lower(?1)
                   AND username != ?2",
                params![email, exclude],
                |r| r.get(0),
            )?
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM users
                 WHERE email != '' AND lower(email) = lower(?1)",
                params![email],
                |r| r.get(0),
            )?
        };
        Ok(count > 0)
    }

    pub fn find_user(&self, username: &str) -> Result<Option<UserAuth>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, username, password_hash, display_name, email, enabled, totp_enabled, email_verified
                 FROM users WHERE username = ?1",
                params![username],
                |r| {
                    Ok(UserAuth {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        display_name: r.get(3)?,
                        email: r.get(4)?,
                        enabled: r.get::<i64>(5)? != 0,
                        totp_enabled: r.get::<i64>(6)? != 0,
                        email_verified: r.get::<i64>(7)? != 0,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_password(&self, username: &str, password_hash: &str) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "UPDATE users SET password_hash = ?2, updated_at = ?3 WHERE username = ?1",
            params![username, password_hash, crate::now()],
        )?;
        Ok(n > 0)
    }

    pub fn set_user_profile(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.conn();
        if !email.trim().is_empty() && Self::email_in_use_conn(&conn, email, Some(username))? {
            return Err(StoreError::EmailTaken);
        }
        let n = conn.execute(
            "UPDATE users SET display_name = ?2, email = ?3, updated_at = ?4 WHERE username = ?1",
            params![username, display_name, email, crate::now()],
        )?;
        Ok(n > 0)
    }

    pub fn find_user_by_id(&self, id: i64) -> Result<Option<UserAuth>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, username, password_hash, display_name, email, enabled, totp_enabled, email_verified
                 FROM users WHERE id = ?1",
                params![id],
                |r| {
                    Ok(UserAuth {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        display_name: r.get(3)?,
                        email: r.get(4)?,
                        enabled: r.get::<i64>(5)? != 0,
                        totp_enabled: r.get::<i64>(6)? != 0,
                        email_verified: r.get::<i64>(7)? != 0,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_enabled(&self, username: &str, enabled: bool) -> Result<bool, StoreError> {
        let conn = self.conn();
        let now = crate::now();
        let n = conn.execute(
            "UPDATE users SET enabled = ?2, updated_at = ?3 WHERE username = ?1",
            params![username, enabled as i64, now],
        )?;
        if n > 0
            && !enabled
            && let Some(id) = conn
                .query_row(
                    "SELECT id FROM users WHERE username = ?1",
                    params![username],
                    |r| r.get::<i64>(0),
                )
                .optional()?
        {
            // Disabling must kill live sessions and OAuth tokens so a later
            // re-enable does not resurrect old credentials.
            conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![id])?;
            conn.execute("DELETE FROM refresh_tokens WHERE user_id = ?1", params![id])?;
            conn.execute("DELETE FROM access_tokens WHERE user_id = ?1", params![id])?;
        }
        Ok(n > 0)
    }

    pub fn revoke_all_user_tokens(&self, user_id: i64) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM refresh_tokens WHERE user_id = ?1",
            params![user_id],
        )?;
        conn.execute(
            "DELETE FROM access_tokens WHERE user_id = ?1",
            params![user_id],
        )?;
        Ok(())
    }

    pub fn delete_all_sessions(&self, user_id: i64) -> Result<(), StoreError> {
        self.conn()
            .execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        Ok(())
    }

    /// Store a base32 TOTP secret; the factor stays disabled until the user
    /// confirms a code from their authenticator app.
    pub fn set_totp_secret(&self, username: &str, secret_b32: &str) -> Result<bool, StoreError> {
        let conn = self.conn();
        let n = conn.execute(
            "UPDATE users SET totp_secret = ?2, totp_enabled = 0, totp_last_step = 0, updated_at = ?3 WHERE username = ?1",
            params![username, secret_b32, crate::now()],
        )?;
        if n > 0 {
            conn.execute(
                "DELETE FROM recovery_codes WHERE user_id = (SELECT id FROM users WHERE username = ?1)",
                params![username],
            )?;
        }
        Ok(n > 0)
    }

    pub fn set_totp_enabled(&self, username: &str, enabled: bool) -> Result<bool, StoreError> {
        let conn = self.conn();
        let n = if enabled {
            conn.execute(
                "UPDATE users SET totp_enabled = 1, updated_at = ?2 WHERE username = ?1 AND totp_secret != ''",
                params![username, crate::now()],
            )?
        } else {
            let changed = conn.execute(
                "UPDATE users SET totp_secret = '', totp_enabled = 0, totp_last_step = 0, updated_at = ?2 WHERE username = ?1",
                params![username, crate::now()],
            )?;
            if changed > 0 {
                conn.execute(
                    "DELETE FROM recovery_codes WHERE user_id = (SELECT id FROM users WHERE username = ?1)",
                    params![username],
                )?;
            }
            changed
        };
        Ok(n > 0)
    }

    /// Atomically record a TOTP step as used; false means it was replayed.
    pub fn consume_totp_step(&self, username: &str, step: i64) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "UPDATE users SET totp_last_step = ?2
             WHERE username = ?1 AND totp_enabled = 1 AND totp_last_step < ?2",
            params![username, step],
        )?;
        Ok(n > 0)
    }

    pub fn replace_recovery_codes(
        &self,
        user_id: i64,
        hashes: &[String],
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1",
            params![user_id],
        )?;
        let now = crate::now();
        for hash in hashes {
            tx.execute(
                "INSERT INTO recovery_codes (user_id, code_hash, used, created_at) VALUES (?1, ?2, 0, ?3)",
                params![user_id, hash, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Mark a recovery code used; true only on first use.
    pub fn consume_recovery_code(&self, user_id: i64, code_hash: &str) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "UPDATE recovery_codes SET used = 1
             WHERE user_id = ?1 AND code_hash = ?2 AND used = 0",
            params![user_id, code_hash],
        )?;
        Ok(n > 0)
    }

    pub fn count_unused_recovery_codes(&self, user_id: i64) -> Result<i64, StoreError> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1 AND used = 0",
            params![user_id],
            |r| r.get(0),
        )?)
    }

    pub fn delete_all_webauthn_credentials(&self, user_id: i64) -> Result<usize, StoreError> {
        Ok(self.conn().execute(
            "DELETE FROM webauthn_credentials WHERE user_id = ?1",
            params![user_id],
        )?)
    }

    pub fn totp_secret_for(&self, username: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT totp_secret FROM users WHERE username = ?1 AND totp_enabled = 1",
                params![username],
                |r| r.get(0),
            )
            .optional()?
            .filter(|s: &String| !s.is_empty()))
    }

    /// Enrollment secret regardless of enabled state (empty = none stored).
    pub fn totp_secret_any(&self, username: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT totp_secret FROM users WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?
            .filter(|s: &String| !s.is_empty()))
    }

    /// Persistent key/value rows (config_kv table); holds the JWT signing seed.
    pub fn kv_get(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn()
            .query_row("SELECT v FROM config_kv WHERE k = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn kv_set(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO config_kv (k, v) VALUES (?1, ?2)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, value],
        )?;
        Ok(())
    }

    /// Atomically return an existing value or insert `candidate`; avoids
    /// races when two first requests both try to initialize a key.
    pub fn kv_get_or_init(&self, key: &str, candidate: &str) -> Result<String, StoreError> {
        let conn = self.conn();
        if let Some(v) = conn
            .query_row("SELECT v FROM config_kv WHERE k = ?1", params![key], |r| {
                r.get::<String>(0)
            })
            .optional()?
        {
            return Ok(v);
        }
        conn.execute(
            "INSERT INTO config_kv (k, v) VALUES (?1, ?2)
             ON CONFLICT (k) DO NOTHING",
            params![key, candidate],
        )?;
        Ok(
            conn.query_row("SELECT v FROM config_kv WHERE k = ?1", params![key], |r| {
                r.get(0)
            })?,
        )
    }

    // ---- WebAuthn credentials & email OTP (schema v6) ----

    pub fn add_webauthn_credential(
        &self,
        id_b64: &str,
        user_id: i64,
        passkey_json: &str,
        label: &str,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO webauthn_credentials (id, user_id, passkey_json, label, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (id) DO UPDATE SET
                    user_id = excluded.user_id,
                    passkey_json = excluded.passkey_json,
                    label = excluded.label,
                    created_at = excluded.created_at",
            params![id_b64, user_id, passkey_json, label, crate::now()],
        )?;
        Ok(())
    }

    pub fn list_webauthn_credentials(
        &self,
        user_id: i64,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, label FROM webauthn_credentials WHERE user_id = ?1 ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map(params![user_id], |r| {
                Ok((r.get::<String>(0)?, r.get::<String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Full passkey JSONs for a user, for the authentication ceremony.
    pub fn webauthn_credentials_json(&self, user_id: i64) -> Result<Vec<String>, StoreError> {
        let conn = self.conn();
        let stmt =
            conn.prepare("SELECT passkey_json FROM webauthn_credentials WHERE user_id = ?1")?;
        let rows = stmt
            .query_map(params![user_id], |r| r.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// user_id owning a credential id, if any.
    pub fn webauthn_credential_owner(&self, id_b64: &str) -> Result<Option<i64>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT user_id FROM webauthn_credentials WHERE id = ?1",
                params![id_b64],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn delete_webauthn_credential(
        &self,
        id_b64: &str,
        user_id: i64,
    ) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "DELETE FROM webauthn_credentials WHERE id = ?1 AND user_id = ?2",
            params![id_b64, user_id],
        )? > 0)
    }

    /// Stored passkey JSON for one credential owned by `user_id`.
    pub fn webauthn_credential_json(
        &self,
        id_b64: &str,
        user_id: i64,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT passkey_json FROM webauthn_credentials WHERE id = ?1 AND user_id = ?2",
                params![id_b64, user_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Persist updated passkey properties (sign-counter/backup flags) after
    /// a successful assertion.
    pub fn update_webauthn_credential(
        &self,
        id_b64: &str,
        passkey_json: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "UPDATE webauthn_credentials SET passkey_json = ?2 WHERE id = ?1",
            params![id_b64, passkey_json],
        )? > 0)
    }

    pub fn put_email_otp(
        &self,
        token_hash: &str,
        user_id: i64,
        code_hash: &str,
        rd: &str,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        let now = crate::now();
        self.conn().execute(
            "INSERT INTO email_otps (token_hash, user_id, code_hash, rd, attempts, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)
             ON CONFLICT (token_hash) DO UPDATE SET
                user_id = excluded.user_id,
                code_hash = excluded.code_hash,
                rd = excluded.rd,
                attempts = excluded.attempts,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at",
            params![token_hash, user_id, code_hash, rd, now, now + ttl_secs],
        )?;
        Ok(())
    }

    /// (user_id, code_hash, rd) for a live pending OTP; bumps nothing.
    pub fn peek_email_otp(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<(i64, String, String)>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT user_id, code_hash, rd FROM email_otps WHERE token_hash = ?1 AND expires_at > ?2",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    /// One attempt on a pending OTP; returns the new attempt count, and
    /// deletes the row once it is over the limit or consumed by the caller.
    pub fn bump_email_otp(&self, token_hash: &str) -> Result<i64, StoreError> {
        let conn = self.conn();
        conn.execute(
            "UPDATE email_otps SET attempts = attempts + 1 WHERE token_hash = ?1",
            params![token_hash],
        )?;
        conn.query_row(
            "SELECT attempts FROM email_otps WHERE token_hash = ?1",
            params![token_hash],
            |r| r.get(0),
        )
    }

    pub fn take_email_otp(&self, token_hash: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM email_otps WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    pub fn count_email_otps(&self, user_id: i64, since: i64) -> Result<i64, StoreError> {
        self.conn().query_row(
            "SELECT COUNT(*) FROM email_otps WHERE user_id = ?1 AND created_at > ?2",
            params![user_id, since],
            |r| r.get(0),
        )
    }

    pub fn purge_email_otps(&self, now: i64) -> Result<(), StoreError> {
        self.conn()
            .execute("DELETE FROM email_otps WHERE expires_at < ?1", params![now])?;
        Ok(())
    }

    // ---- admin console ----

    /// Recent audit events, newest first: (id, ts, event, user, remote, detail).
    pub fn list_audit(&self, limit: i64) -> Result<Vec<AuditRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, ts, event, username, remote, detail FROM audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn remove_group(&self, username: &str, group: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM user_groups
             WHERE user_id = (SELECT id FROM users WHERE username = ?1)
               AND group_id = (SELECT id FROM groups WHERE name = ?2)",
            params![username, group],
        )?;
        Ok(())
    }

    pub fn list_clients(&self) -> Result<Vec<Client>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, name, secret_hash, redirect_uris, scopes,
                    allow_client_credentials, allow_introspect, source
             FROM oauth_clients ORDER BY id",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let uris: String = r.get(3)?;
                let scopes: String = r.get(4)?;
                Ok(Client {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    secret_hash: r.get(2)?,
                    redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
                    scopes: scopes
                        .split([' ', ','])
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect(),
                    allow_client_credentials: r.get::<i64>(5)? != 0,
                    allow_introspect: r.get::<i64>(6)? != 0,
                    source: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_client(&self, client_id: &str) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "DELETE FROM oauth_clients WHERE id = ?1",
            params![client_id],
        )? > 0)
    }

    pub fn set_client_introspect(&self, client_id: &str, allow: bool) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "UPDATE oauth_clients SET allow_introspect = ?2 WHERE id = ?1",
            params![client_id, i64::from(allow)],
        )? > 0)
    }

    pub fn set_client_credentials(&self, client_id: &str, allow: bool) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "UPDATE oauth_clients SET allow_client_credentials = ?2 WHERE id = ?1",
            params![client_id, i64::from(allow)],
        )? > 0)
    }

    pub fn delete_user(&self, username: &str) -> Result<bool, StoreError> {
        let conn = self.conn();
        let Some(id) = conn
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                params![username],
                |r| r.get::<i64>(0),
            )
            .optional()?
        else {
            return Ok(false);
        };
        conn.execute(
            "DELETE FROM webauthn_credentials WHERE user_id = ?1",
            params![id],
        )?;
        conn.execute("DELETE FROM email_otps WHERE user_id = ?1", params![id])?;
        let n = conn.execute("DELETE FROM users WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    pub fn add_group(&self, username: &str, group: &str) -> Result<(), StoreError> {
        if !crate::config::valid_group_name(group) {
            return Ok(());
        }
        let conn = self.conn();
        conn.execute(
            "INSERT INTO groups (name) VALUES (?1) ON CONFLICT (name) DO NOTHING",
            params![group],
        )?;
        conn.execute(
            "INSERT INTO user_groups (user_id, group_id)
             SELECT u.id, g.id FROM users u, groups g WHERE u.username = ?1 AND g.name = ?2
             ON CONFLICT (user_id, group_id) DO NOTHING",
            params![username, group],
        )?;
        Ok(())
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT username, display_name, email, enabled, totp_enabled,
                    EXISTS(SELECT 1 FROM webauthn_credentials w WHERE w.user_id = users.id),
                    created_at
             FROM users ORDER BY username",
        )?;
        let mut base = Vec::new();
        let mut it = stmt.query([])?;
        while let Some(r) = it.next()? {
            base.push((
                r.get::<String>(0)?,
                r.get::<String>(1)?,
                r.get::<String>(2)?,
                r.get::<i64>(3)? != 0,
                r.get::<i64>(4)? != 0,
                r.get::<i64>(5)? != 0,
                r.get::<i64>(6)?,
            ));
        }
        drop(it);
        drop(stmt);
        let mut rows = Vec::with_capacity(base.len());
        for (username, display_name, email, enabled, totp_enabled, has_passkey, created_at) in base
        {
            let mut groups = Vec::new();
            let g = conn.prepare(
                "SELECT g.name FROM user_groups ug
                 JOIN groups g ON g.id = ug.group_id
                 JOIN users u ON u.id = ug.user_id
                 WHERE u.username = ?1 ORDER BY g.name",
            )?;
            let mut git = g.query(params![username])?;
            while let Some(gr) = git.next()? {
                groups.push(gr.get::<String>(0)?);
            }
            rows.push(UserRow {
                username,
                display_name,
                email,
                enabled,
                totp_enabled,
                mfa_enabled: totp_enabled || has_passkey,
                created_at,
                groups,
            });
        }
        Ok(rows)
    }

    pub fn list_groups_for_username(&self, username: &str) -> Result<Vec<String>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT g.name FROM user_groups ug
             JOIN groups g ON g.id = ug.group_id
             JOIN users u ON u.id = ug.user_id
             WHERE u.username = ?1 ORDER BY g.name",
        )?;
        let mut rows = Vec::new();
        let mut it = stmt.query(params![username])?;
        while let Some(r) = it.next()? {
            rows.push(r.get::<String>(0)?);
        }
        Ok(rows)
    }

    pub fn list_user_audit(&self, username: &str, limit: i64) -> Result<Vec<AuditRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, ts, event, username, remote, detail FROM audit
             WHERE username = ?1 OR detail = ?1 OR detail LIKE ?2
             ORDER BY id DESC LIMIT ?3",
        )?;
        let pattern = format!("%{username}%");
        let rows = stmt
            .query_map(params![username, pattern, limit], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn count_active_sessions(&self, now: i64) -> Result<i64, StoreError> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM sessions WHERE expires_at > ?1",
            params![now],
            |r| r.get(0),
        )?)
    }

    // ---- sessions ----

    pub fn create_session(
        &self,
        user_id: i64,
        token_hash: &[u8],
        now: i64,
        ttl_secs: i64,
    ) -> Result<String, StoreError> {
        self.create_session_full(user_id, token_hash, now, ttl_secs, "", "", "")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_session_full(
        &self,
        user_id: i64,
        token_hash: &[u8],
        now: i64,
        ttl_secs: i64,
        impersonator: &str,
        ip: &str,
        user_agent: &str,
    ) -> Result<String, StoreError> {
        let csrf = crypto::hex(&crypto::random_token()?);
        self.conn().execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at, last_seen_at, impersonator, ip, user_agent)
             VALUES (?1, ?2, ?3, ?4, ?5, ?4, ?6, ?7, ?8)",
            params![
                token_hash.to_vec(),
                user_id,
                csrf,
                now,
                now + ttl_secs,
                impersonator,
                ip,
                user_agent
            ],
        )?;
        Ok(csrf)
    }

    /// Resolve a session token digest to its user, if the session is alive
    /// (absolute and optional idle lifetime) and the user is enabled.
    pub fn session_user(
        &self,
        token_hash: &[u8],
        now: i64,
    ) -> Result<Option<SessionUser>, StoreError> {
        self.session_user_idle(token_hash, now, 0)
    }

    /// Like `session_user`, but also rejects sessions idle longer than
    /// `idle_secs` (0 disables idle expiry).
    pub fn user_has_active_session(&self, user_id: i64, now: i64) -> Result<bool, StoreError> {
        let count: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ?1 AND expires_at > ?2",
            params![user_id, now],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn session_user_idle(
        &self,
        token_hash: &[u8],
        now: i64,
        idle_secs: i64,
    ) -> Result<Option<SessionUser>, StoreError> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT u.id, u.username, u.display_name, u.email, u.totp_enabled,
                        EXISTS(SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id),
                        s.impersonator, s.ip, s.user_agent, s.created_at
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2 AND u.enabled = 1
                   AND (?3 = 0 OR s.last_seen_at > ?2 - ?3)",
                params![token_hash.to_vec(), now, idle_secs],
                |r| {
                    let totp: bool = r.get::<i64>(4)? != 0;
                    let passkey: bool = r.get::<i64>(5)? != 0;
                    Ok(SessionUser {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        display_name: r.get(2)?,
                        email: r.get(3)?,
                        groups: Vec::new(),
                        mfa_enabled: totp || passkey,
                        impersonator: r.get(6)?,
                        ip: r.get(7)?,
                        user_agent: r.get(8)?,
                        created_at: r.get(9)?,
                    })
                },
            )
            .optional()?;
        let Some(mut user) = row else {
            return Ok(None);
        };
        let g = conn.prepare(
            "SELECT g.name FROM user_groups ug
             JOIN groups g ON g.id = ug.group_id
             WHERE ug.user_id = ?1 ORDER BY g.name",
        )?;
        let mut git = g.query(params![user.id])?;
        while let Some(gr) = git.next()? {
            user.groups.push(gr.get::<String>(0)?);
        }
        Ok(Some(user))
    }

    /// Sliding activity marker, written at most once a minute per session.
    pub fn touch_session(&self, token_hash: &[u8], now: i64) -> Result<(), StoreError> {
        self.conn().execute(
            "UPDATE sessions SET last_seen_at = ?2
             WHERE token_hash = ?1 AND last_seen_at < ?2 - 60",
            params![token_hash.to_vec(), now],
        )?;
        Ok(())
    }

    pub fn session_csrf(&self, token_hash: &[u8]) -> Result<String, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT csrf_token FROM sessions WHERE token_hash = ?1",
                params![token_hash.to_vec()],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn delete_session(&self, token_hash: &[u8]) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![token_hash.to_vec()],
        )?;
        Ok(())
    }

    pub fn purge_expired_sessions(&self, now: i64) -> Result<(), StoreError> {
        self.conn()
            .execute("DELETE FROM sessions WHERE expires_at < ?1", params![now])?;
        Ok(())
    }

    // ---- external identity linking ----

    pub fn linked_user_id(&self, source: &str, subject: &str) -> Result<Option<i64>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT user_id FROM linked_accounts WHERE source = ?1 AND subject = ?2",
                params![source, subject],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn link_identity(
        &self,
        source: &str,
        subject: &str,
        user_id: i64,
        email: &str,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO linked_accounts (source, subject, user_id, email, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (source, subject) DO NOTHING",
            params![source, subject, user_id, email, crate::now()],
        )?;
        Ok(())
    }

    pub fn user_id_by_email(&self, email: &str) -> Result<Option<i64>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id FROM users WHERE lower(email) = lower(?1) AND enabled = 1",
                params![email],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Any account using this e-mail address, enabled or not: (id, enabled).
    pub fn user_by_email_any(&self, email: &str) -> Result<Option<(i64, bool)>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, enabled FROM users WHERE lower(email) = lower(?1)",
                params![email],
                |r| Ok((r.get(0)?, r.get::<i64>(1)? != 0)),
            )
            .optional()?)
    }

    /// Local user created by an upstream login: `password_hash` stays empty,
    /// which no password login can ever satisfy.
    pub fn create_oauth_user(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
    ) -> Result<i64, StoreError> {
        let now = crate::now();
        let conn = self.conn();
        if !email.trim().is_empty() && Self::email_in_use_conn(&conn, email, None)? {
            return Err(StoreError::EmailTaken);
        }
        let res = conn.query_row(
            "INSERT INTO users (username, password_hash, display_name, email, created_at, updated_at)
             VALUES (?1, '', ?2, ?3, ?4, ?4) RETURNING id",
            params![username, display_name, email, now],
            |r| r.get::<i64>(0),
        );
        match res {
            Ok(id) => Ok(id),
            Err(e) if is_unique_violation(&e) => Err(StoreError::UsernameTaken),
            Err(e) => Err(e),
        }
    }

    pub fn prune_audit(&self, older_than_ts: i64) -> Result<(), StoreError> {
        self.conn()
            .execute("DELETE FROM audit WHERE ts < ?1", params![older_than_ts])?;
        Ok(())
    }

    // ---- login throttling ----

    /// Seconds left in a lockout, if any.
    pub fn throttle_check(&self, username: &str, now: i64) -> Result<Option<i64>, StoreError> {
        let until: Option<i64> = self
            .conn()
            .query_row(
                "SELECT locked_until FROM throttles WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        Ok(until.filter(|&u| u > now).map(|u| u - now))
    }

    pub fn throttle_fail(&self, username: &str, now: i64) -> Result<(), StoreError> {
        self.throttle_fail_limit(
            username,
            now,
            THROTTLE_THRESHOLD,
            THROTTLE_LOCK_BASE_SECS,
            THROTTLE_LOCK_MAX_SECS,
        )
    }

    /// Generic failure counter used for account, IP, TOTP and client buckets.
    pub fn throttle_fail_limit(
        &self,
        username: &str,
        now: i64,
        threshold: i64,
        base_secs: i64,
        max_secs: i64,
    ) -> Result<(), StoreError> {
        let conn = self.conn();
        let existing: Option<(i64, i64)> = conn
            .query_row(
                "SELECT fail_count, updated_at FROM throttles WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (count, new_lock) = match existing {
            None => (1, 0),
            Some((fail_count, updated_at)) => {
                let base = if now.saturating_sub(updated_at) > THROTTLE_WINDOW_SECS {
                    0
                } else {
                    fail_count
                };
                let n = base + 1;
                let lock = if n >= threshold {
                    now + backoff_secs_limit(n, threshold, base_secs, max_secs)
                } else {
                    0
                };
                (n, lock)
            }
        };
        conn.execute(
            "INSERT INTO throttles (username, fail_count, locked_until, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(username) DO UPDATE SET
                fail_count = ?2, locked_until = ?3, updated_at = ?4",
            params![username, count, new_lock, now],
        )?;
        Ok(())
    }

    pub fn throttle_clear(&self, username: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM throttles WHERE username = ?1",
            params![username],
        )?;
        Ok(())
    }

    /// Clear all login/TOTP throttle buckets for one account.
    pub fn clear_user_throttles(&self, username: &str, email: &str) -> Result<(), StoreError> {
        let conn = self.conn();
        for key in [
            username.to_string(),
            email.trim().to_lowercase(),
            format!("totp:{username}"),
        ] {
            if key.is_empty() {
                continue;
            }
            conn.execute("DELETE FROM throttles WHERE username = ?1", params![key])?;
        }
        Ok(())
    }

    pub fn purge_throttles(&self, before_ts: i64) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM throttles WHERE updated_at < ?1 AND locked_until <= ?1",
            params![before_ts],
        )?;
        Ok(())
    }

    // ---- password reset tokens ----

    pub fn put_password_reset(
        &self,
        token_hash: &str,
        user_id: i64,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO password_resets (token_hash, user_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, user_id, now, now + ttl_secs],
        )?;
        Ok(())
    }

    pub fn peek_password_reset(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<i64>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT user_id FROM password_resets WHERE token_hash = ?1 AND expires_at > ?2",
                params![token_hash, now],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Single-use: consumes the token and returns its user id.
    pub fn consume_password_reset(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<i64>, StoreError> {
        let conn = self.conn();
        if conn.is_mysql() {
            let uid: Option<i64> = conn
                .query_row(
                    "SELECT user_id FROM password_resets WHERE token_hash = ?1 AND expires_at > ?2",
                    params![token_hash, now],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = uid {
                let deleted = conn.execute(
                    "DELETE FROM password_resets WHERE token_hash = ?1 AND expires_at > ?2",
                    params![token_hash, now],
                )?;
                if deleted > 0 {
                    return Ok(Some(id));
                }
            }
            return Ok(None);
        }
        Ok(conn
            .query_row(
                "DELETE FROM password_resets WHERE token_hash = ?1 AND expires_at > ?2 RETURNING user_id",
                params![token_hash, now],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn delete_password_resets_for_user(&self, user_id: i64) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM password_resets WHERE user_id = ?1",
            params![user_id],
        )?;
        Ok(())
    }

    pub fn count_password_resets(&self, user_id: i64, since: i64) -> Result<i64, StoreError> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM password_resets WHERE user_id = ?1 AND created_at > ?2",
            params![user_id, since],
            |r| r.get(0),
        )?)
    }

    // ---- audit ----

    pub fn audit(
        &self,
        event: &str,
        username: &str,
        remote: &str,
        detail: &str,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO audit (ts, event, username, remote, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![crate::now(), event, username, remote, detail],
        )?;
        Ok(())
    }

    // ---- OAuth issuer: clients, consents, codes, tokens, magic links ----

    pub fn upsert_client(&self, c: &Client) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO oauth_clients (id, name, secret_hash, redirect_uris, scopes,
                allow_client_credentials, allow_introspect, source, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                name = ?2, secret_hash = ?3, redirect_uris = ?4, scopes = ?5,
                allow_client_credentials = ?6, allow_introspect = ?7",
            params![
                c.id,
                c.name,
                c.secret_hash,
                serde_json::to_string(&c.redirect_uris).map_err(anyhow::Error::from)?,
                c.scopes.join(","),
                c.allow_client_credentials as i64,
                c.allow_introspect as i64,
                c.source,
                crate::now(),
            ],
        )?;
        Ok(())
    }

    pub fn find_client(&self, id: &str) -> Result<Option<Client>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, name, secret_hash, redirect_uris, scopes,
                        allow_client_credentials, allow_introspect, source
                 FROM oauth_clients WHERE id = ?1",
                params![id],
                |r| {
                    let uris: String = r.get(3)?;
                    let scopes: String = r.get(4)?;
                    Ok(Client {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        secret_hash: r.get(2)?,
                        redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
                        scopes: scopes
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect(),
                        allow_client_credentials: r.get::<i64>(5)? != 0,
                        allow_introspect: r.get::<i64>(6)? != 0,
                        source: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn consent_granted(
        &self,
        user_id: i64,
        client_id: &str,
        scopes: &[String],
    ) -> Result<bool, StoreError> {
        let stored: Option<String> = self
            .conn()
            .query_row(
                "SELECT scopes FROM consents WHERE user_id = ?1 AND client_id = ?2",
                params![user_id, client_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(stored) = stored else {
            return Ok(false);
        };
        let have: Vec<String> = stored.split(',').map(str::to_owned).collect();
        Ok(scopes.iter().all(|s| have.iter().any(|h| h == s)))
    }

    pub fn grant_consent(
        &self,
        user_id: i64,
        client_id: &str,
        scopes: &[String],
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO consents (user_id, client_id, scopes, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_id, client_id) DO UPDATE SET scopes = ?3",
            params![user_id, client_id, scopes.join(","), crate::now()],
        )?;
        Ok(())
    }

    pub fn revoke_consent(&self, user_id: i64, client_id: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM consents WHERE user_id = ?1 AND client_id = ?2",
            params![user_id, client_id],
        )?;
        self.revoke_client_tokens(user_id, client_id)?;
        Ok(())
    }

    pub fn list_consents(&self, user_id: i64) -> Result<Vec<(String, String, String)>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT c.client_id, cl.name, c.scopes FROM consents c
             JOIN oauth_clients cl ON cl.id = c.client_id
             WHERE c.user_id = ?1 ORDER BY c.created_at",
        )?;
        let mut rows = Vec::new();
        let mut it = stmt.query(params![user_id])?;
        while let Some(r) = it.next()? {
            rows.push((r.get(0)?, r.get(1)?, r.get(2)?));
        }
        Ok(rows)
    }

    pub fn list_links(&self, user_id: i64) -> Result<Vec<(String, String)>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT source, email FROM linked_accounts WHERE user_id = ?1 ORDER BY source",
        )?;
        let mut rows = Vec::new();
        let mut it = stmt.query(params![user_id])?;
        while let Some(r) = it.next()? {
            rows.push((r.get(0)?, r.get(1)?));
        }
        Ok(rows)
    }

    pub fn unlink_identity(&self, user_id: i64, source: &str) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "DELETE FROM linked_accounts WHERE user_id = ?1 AND source = ?2",
            params![user_id, source],
        )?;
        Ok(n > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_code(
        &self,
        code_hash: &str,
        user_id: i64,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        challenge: &str,
        resource: &str,
        nonce: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO authorization_codes (code_hash, user_id, client_id, redirect_uri, scope,
                code_challenge, resource, nonce, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                code_hash,
                user_id,
                client_id,
                redirect_uri,
                scope,
                challenge,
                resource,
                nonce,
                now + 300
            ],
        )?;
        Ok(())
    }

    /// Single-use: consumed rows are deleted.
    pub fn consume_code(&self, code_hash: &str, now: i64) -> Result<Option<CodeGrant>, StoreError> {
        let conn = self.conn();
        if conn.is_mysql() {
            let grant = conn
                .query_row(
                    "SELECT user_id, client_id, redirect_uri, scope, code_challenge, resource, nonce
                     FROM authorization_codes WHERE code_hash = ?1 AND expires_at > ?2",
                    params![code_hash, now],
                    |r| {
                        Ok(CodeGrant {
                            user_id: r.get(0)?,
                            client_id: r.get(1)?,
                            redirect_uri: r.get(2)?,
                            scope: r.get(3)?,
                            code_challenge: r.get(4)?,
                            resource: r.get(5)?,
                            nonce: r.get(6)?,
                        })
                    },
                )
                .optional()?;
            if let Some(g) = grant {
                let deleted = conn.execute(
                    "DELETE FROM authorization_codes WHERE code_hash = ?1 AND expires_at > ?2",
                    params![code_hash, now],
                )?;
                if deleted > 0 {
                    return Ok(Some(g));
                }
            }
            return Ok(None);
        }
        Ok(conn
            .query_row(
                "DELETE FROM authorization_codes WHERE code_hash = ?1 AND expires_at > ?2
                 RETURNING user_id, client_id, redirect_uri, scope, code_challenge, resource, nonce",
                params![code_hash, now],
                |r| {
                    Ok(CodeGrant {
                        user_id: r.get(0)?,
                        client_id: r.get(1)?,
                        redirect_uri: r.get(2)?,
                        scope: r.get(3)?,
                        code_challenge: r.get(4)?,
                        resource: r.get(5)?,
                        nonce: r.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_access_token(
        &self,
        hash: &str,
        user_id: Option<i64>,
        client_id: &str,
        scope: &str,
        resource: &str,
        now: i64,
        ttl: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO access_tokens (token_hash, user_id, client_id, scope, resource, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![hash, user_id, client_id, scope, resource, now, now + ttl],
        )?;
        Ok(())
    }

    pub fn find_access_token(&self, hash: &str, now: i64) -> Result<Option<TokenInfo>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT t.client_id, t.scope, t.resource, t.expires_at, t.user_id, u.username
                 FROM access_tokens t LEFT JOIN users u ON u.id = t.user_id
                 WHERE t.token_hash = ?1 AND t.expires_at > ?2",
                params![hash, now],
                |r| {
                    Ok(TokenInfo {
                        client_id: r.get(0)?,
                        scope: r.get(1)?,
                        resource: r.get(2)?,
                        expires_at: r.get(3)?,
                        user_id: r.get(4)?,
                        username: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn delete_access_token(&self, hash: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM access_tokens WHERE token_hash = ?1",
            params![hash],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_refresh_token(
        &self,
        hash: &str,
        user_id: i64,
        client_id: &str,
        scope: &str,
        resource: &str,
        now: i64,
        ttl: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO refresh_tokens (token_hash, user_id, client_id, scope, resource, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![hash, user_id, client_id, scope, resource, now, now + ttl],
        )?;
        Ok(())
    }

    /// Peek a refresh token's original scope/resource (owned by `client_id`)
    /// without marking it used, so scope validation can happen first.
    pub fn refresh_token_info(
        &self,
        hash: &str,
        client_id: &str,
    ) -> Result<Option<(String, String)>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT scope, resource FROM refresh_tokens
                 WHERE token_hash = ?1 AND client_id = ?2",
                params![hash, client_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Rotation with reuse detection: a second use of a rotated token kills
    /// every token for that user+client. The owning client is checked before
    /// the token is marked used, so another client cannot burn it.
    pub fn use_refresh_token(
        &self,
        hash: &str,
        now: i64,
        expected_client: &str,
    ) -> Result<RefreshOutcome, StoreError> {
        let conn = self.conn();
        let row: Option<(i64, String, String, String, i64, i64)> = conn
            .query_row(
                "SELECT user_id, client_id, scope, resource, expires_at, used
                 FROM refresh_tokens WHERE token_hash = ?1 AND client_id = ?2",
                params![hash, expected_client],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((user_id, client_id, scope, resource, expires_at, used)) = row else {
            return Ok(RefreshOutcome::Invalid);
        };
        if expires_at <= now {
            conn.execute(
                "DELETE FROM refresh_tokens WHERE token_hash = ?1",
                params![hash],
            )?;
            return Ok(RefreshOutcome::Invalid);
        }
        if used == 1 {
            conn.execute(
                "DELETE FROM refresh_tokens WHERE user_id = ?1 AND client_id = ?2",
                params![user_id, client_id],
            )?;
            conn.execute(
                "DELETE FROM access_tokens WHERE user_id = ?1 AND client_id = ?2",
                params![user_id, client_id],
            )?;
            return Ok(RefreshOutcome::Reused);
        }
        conn.execute(
            "UPDATE refresh_tokens SET used = 1 WHERE token_hash = ?1",
            params![hash],
        )?;
        Ok(RefreshOutcome::Valid(RefreshData {
            user_id,
            client_id,
            scope,
            resource,
        }))
    }

    pub fn revoke_client_tokens(&self, user_id: i64, client_id: &str) -> Result<(), StoreError> {
        let conn = self.conn();
        Self::revoke_client_tokens_conn(&conn, user_id, client_id)
    }

    /// Revoke every token issued to a client (admin revoke path).
    pub fn revoke_all_client_tokens(&self, client_id: &str) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM refresh_tokens WHERE client_id = ?1",
            params![client_id],
        )?;
        conn.execute(
            "DELETE FROM access_tokens WHERE client_id = ?1",
            params![client_id],
        )?;
        Ok(())
    }

    /// Store a Pushed Authorization Request (RFC 9126).
    pub fn put_pushed_request(
        &self,
        request_uri: &str,
        client_id: &str,
        payload: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO pushed_auth_requests (request_uri, client_id, payload, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![request_uri, client_id, payload, now, now + ttl_secs],
        )?;
        Ok(())
    }

    /// Atomically consume a Pushed Authorization Request if unexpired and matching `client_id`.
    pub fn consume_pushed_request(
        &self,
        request_uri: &str,
        client_id: &str,
        now: i64,
    ) -> Result<Option<String>, StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM pushed_auth_requests WHERE expires_at <= ?1",
            params![now],
        )?;
        if conn.is_mysql() {
            let payload: Option<String> = conn
                .query_row(
                    "SELECT payload FROM pushed_auth_requests
                     WHERE request_uri = ?1 AND client_id = ?2 AND expires_at > ?3",
                    params![request_uri, client_id, now],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(p) = payload {
                let deleted = conn.execute(
                    "DELETE FROM pushed_auth_requests
                     WHERE request_uri = ?1 AND client_id = ?2 AND expires_at > ?3",
                    params![request_uri, client_id, now],
                )?;
                if deleted > 0 {
                    return Ok(Some(p));
                }
            }
            return Ok(None);
        }
        let payload: Option<String> = conn
            .query_row(
                "DELETE FROM pushed_auth_requests
                 WHERE request_uri = ?1 AND client_id = ?2 AND expires_at > ?3
                 RETURNING payload",
                params![request_uri, client_id, now],
                |r| r.get(0),
            )
            .optional()?;
        Ok(payload)
    }

    // ---- Cloudflare Access-style service tokens ----

    pub fn create_service_token(
        &self,
        name: &str,
        client_id: &str,
        secret_hash: &str,
        created_by: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<i64, StoreError> {
        let conn = self.conn();
        let id: i64 = conn.query_row(
            "INSERT INTO service_tokens (name, client_id, secret_hash, created_by, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING id",
            params![name, client_id, secret_hash, created_by, now, expires_at],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    pub fn list_service_tokens(&self) -> Result<Vec<ServiceTokenRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, name, client_id, created_by, created_at, expires_at, last_seen_at
             FROM service_tokens ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ServiceTokenRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    client_id: r.get(2)?,
                    created_by: r.get(3)?,
                    created_at: r.get(4)?,
                    expires_at: r.get(5)?,
                    last_seen_at: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_service_token(&self, id: i64) -> Result<bool, StoreError> {
        let n = self
            .conn()
            .execute("DELETE FROM service_tokens WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    /// Verify a `CF-Access-Client-Id` / `CF-Access-Client-Secret` pair.
    /// Returns `Some(ServiceTokenRow)` if valid and unexpired, updating `last_seen_at`.
    pub fn verify_service_token(
        &self,
        client_id: &str,
        secret_hash: &str,
        now: i64,
    ) -> Result<Option<ServiceTokenRow>, StoreError> {
        let conn = self.conn();
        let row: Option<(ServiceTokenRow, String)> = conn
            .query_row(
                "SELECT id, name, client_id, created_by, created_at, expires_at, last_seen_at, secret_hash
                 FROM service_tokens WHERE client_id = ?1",
                params![client_id],
                |r| {
                    Ok((
                        ServiceTokenRow {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            client_id: r.get(2)?,
                            created_by: r.get(3)?,
                            created_at: r.get(4)?,
                            expires_at: r.get(5)?,
                            last_seen_at: r.get(6)?,
                        },
                        r.get::<String>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((st, stored_hash)) = row else {
            return Ok(None);
        };
        if st.expires_at != 0 && st.expires_at <= now {
            return Ok(None);
        }
        if !crate::crypto::ct_eq_str(&stored_hash, secret_hash) {
            return Ok(None);
        }
        let _ = conn.execute(
            "UPDATE service_tokens SET last_seen_at = ?1 WHERE id = ?2",
            params![now, st.id],
        );
        Ok(Some(st))
    }

    fn revoke_client_tokens_conn(
        conn: &Connection,
        user_id: i64,
        client_id: &str,
    ) -> Result<(), StoreError> {
        conn.execute(
            "DELETE FROM refresh_tokens WHERE user_id = ?1 AND client_id = ?2",
            params![user_id, client_id],
        )?;
        conn.execute(
            "DELETE FROM access_tokens WHERE user_id = ?1 AND client_id = ?2",
            params![user_id, client_id],
        )?;
        Ok(())
    }

    /// Revoke a token (access or refresh) only if it belongs to `client_id`.
    /// Revoking a refresh token also drops the whole family for that
    /// user+client, and its current access tokens.
    pub fn revoke_token_for_client(&self, hash: &str, client_id: &str) -> Result<(), StoreError> {
        let conn = self.conn();
        let refresh: Option<(i64, String)> = conn
            .query_row(
                "SELECT user_id, client_id FROM refresh_tokens WHERE token_hash = ?1",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((user_id, owner)) = refresh {
            if owner == client_id {
                Self::revoke_client_tokens_conn(&conn, user_id, client_id)?;
            }
            return Ok(());
        }
        conn.execute(
            "DELETE FROM access_tokens WHERE token_hash = ?1 AND client_id = ?2",
            params![hash, client_id],
        )?;
        Ok(())
    }

    pub fn put_magic_link(
        &self,
        hash: &str,
        email: &str,
        rd: &str,
        now: i64,
        ttl: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO magic_links (token_hash, email, rd, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![hash, email, rd, now, now + ttl],
        )?;
        Ok(())
    }

    pub fn take_magic_link(
        &self,
        hash: &str,
        now: i64,
    ) -> Result<Option<(String, String)>, StoreError> {
        let conn = self.conn();
        if conn.is_mysql() {
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT email, rd FROM magic_links WHERE token_hash = ?1 AND expires_at > ?2",
                    params![hash, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some(val) = row {
                let deleted = conn.execute(
                    "DELETE FROM magic_links WHERE token_hash = ?1 AND expires_at > ?2",
                    params![hash, now],
                )?;
                if deleted > 0 {
                    return Ok(Some(val));
                }
            }
            return Ok(None);
        }
        Ok(conn
            .query_row(
                "DELETE FROM magic_links WHERE token_hash = ?1 AND expires_at > ?2 RETURNING email, rd",
                params![hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn count_magic_links(&self, email: &str, since: i64) -> Result<i64, StoreError> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM magic_links WHERE email = ?1 AND created_at > ?2",
            params![email, since],
            |r| r.get(0),
        )?)
    }

    pub fn list_user_sessions(
        &self,
        user_id: i64,
    ) -> Result<Vec<(String, i64, i64, i64)>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT token_hash, created_at, last_seen_at, expires_at
             FROM sessions WHERE user_id = ?1 ORDER BY last_seen_at DESC",
        )?;
        let mut rows = Vec::new();
        let mut it = stmt.query(params![user_id])?;
        while let Some(r) = it.next()? {
            let hash: Vec<u8> = r.get(0)?;
            let prefix = crypto::hex(&hash)[..12.min(hash.len() * 2)].to_string();
            rows.push((prefix, r.get(1)?, r.get(2)?, r.get(3)?));
        }
        Ok(rows)
    }

    pub fn delete_session_by_prefix(&self, user_id: i64, prefix: &str) -> Result<bool, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare("SELECT token_hash FROM sessions WHERE user_id = ?1")?;
        let mut to_delete = Vec::new();
        let mut it = stmt.query(params![user_id])?;
        while let Some(r) = it.next()? {
            let hash: Vec<u8> = r.get(0)?;
            if crypto::hex(&hash).starts_with(prefix) {
                to_delete.push(hash);
            }
        }
        let mut deleted = false;
        for hash in to_delete {
            let n = conn.execute(
                "DELETE FROM sessions WHERE user_id = ?1 AND token_hash = ?2",
                params![user_id, hash],
            )?;
            deleted = deleted || n > 0;
        }
        Ok(deleted)
    }

    pub fn delete_other_sessions(&self, user_id: i64, keep_hash: &[u8]) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token_hash != ?2",
            params![user_id, keep_hash.to_vec()],
        )?;
        Ok(())
    }

    pub fn purge_oauth(&self, now: i64) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM authorization_codes WHERE expires_at < ?1",
            params![now],
        )?;
        conn.execute(
            "DELETE FROM access_tokens WHERE expires_at < ?1",
            params![now],
        )?;
        conn.execute(
            "DELETE FROM refresh_tokens WHERE expires_at < ?1",
            params![now],
        )?;
        conn.execute(
            "DELETE FROM magic_links WHERE expires_at < ?1",
            params![now],
        )?;
        conn.execute(
            "DELETE FROM password_resets WHERE expires_at < ?1",
            params![now],
        )?;
        conn.execute("DELETE FROM email_otps WHERE expires_at < ?1", params![now])?;
        Ok(())
    }

    /// Latest audit row for an event: (ts, username, detail).
    pub fn latest_audit(&self, event: &str) -> Result<Option<(i64, String, String)>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT ts, username, detail FROM audit WHERE event = ?1 ORDER BY id DESC LIMIT 1",
                params![event],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    // ---- admin API tokens ----

    pub fn create_api_token(
        &self,
        name: &str,
        scopes: &str,
        created_by: &str,
        expires_at: i64,
    ) -> Result<(i64, String), StoreError> {
        let token = format!("amt_{}", crypto::hex(&crypto::random_token()?));
        let hash = crypto::hex(&crypto::token_hash(token.as_bytes()));
        let now = crate::now();
        let id = self.conn().query_row(
            "INSERT INTO api_tokens (name, token_hash, scopes, created_by, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING id",
            params![name, hash, scopes, created_by, now, expires_at],
            |r| r.get::<i64>(0),
        )?;
        Ok((id, token))
    }

    pub fn list_api_tokens(&self) -> Result<Vec<ApiTokenRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, name, scopes, created_by, created_at, expires_at, last_used_at
             FROM api_tokens ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ApiTokenRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    scopes: r.get(2)?,
                    created_by: r.get(3)?,
                    created_at: r.get(4)?,
                    expires_at: r.get(5)?,
                    last_used_at: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_api_token(&self, id: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn()
            .execute("DELETE FROM api_tokens WHERE id = ?1", params![id])?
            > 0)
    }

    pub fn find_api_token(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<ApiTokenRow>, StoreError> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT id, name, scopes, created_by, created_at, expires_at, last_used_at
                 FROM api_tokens
                 WHERE token_hash = ?1 AND (expires_at = 0 OR expires_at > ?2)",
                params![token_hash, now],
                |r| {
                    Ok(ApiTokenRow {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        scopes: r.get(2)?,
                        created_by: r.get(3)?,
                        created_at: r.get(4)?,
                        expires_at: r.get(5)?,
                        last_used_at: r.get(6)?,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            conn.execute(
                "UPDATE api_tokens SET last_used_at = ?2 WHERE token_hash = ?1",
                params![token_hash, now],
            )?;
        }
        Ok(row)
    }

    // ---- JWT signing keys ----

    pub fn list_jwt_keys(&self) -> Result<Vec<JwtKeyRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT kid, seed, created_at, retired_at FROM jwt_keys ORDER BY created_at DESC, kid",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(JwtKeyRow {
                    kid: r.get(0)?,
                    seed: r.get(1)?,
                    created_at: r.get(2)?,
                    retired_at: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn add_jwt_key(&self, kid: &str, seed: &str, created_at: i64) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO jwt_keys (kid, seed, created_at, retired_at)
             VALUES (?1, ?2, ?3, 0)
             ON CONFLICT (kid) DO NOTHING",
            params![kid, seed, created_at],
        )?;
        Ok(())
    }

    pub fn retire_jwt_keys(&self, now: i64) -> Result<(), StoreError> {
        self.conn().execute(
            "UPDATE jwt_keys SET retired_at = ?1 WHERE retired_at = 0",
            params![now],
        )?;
        Ok(())
    }

    // ---- webhooks ----

    pub fn create_webhook(
        &self,
        name: &str,
        url: &str,
        secret: &str,
        events: &str,
        enabled: bool,
    ) -> Result<i64, StoreError> {
        let now = crate::now();
        Ok(self.conn().query_row(
            "INSERT INTO webhooks (name, url, secret, events, enabled, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING id",
            params![name, url, secret, events, enabled as i64, now],
            |r| r.get::<i64>(0),
        )?)
    }

    pub fn list_webhooks(&self) -> Result<Vec<WebhookRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, name, url, secret, events, enabled, created_at FROM webhooks ORDER BY id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(WebhookRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    url: r.get(2)?,
                    secret: r.get(3)?,
                    events: r.get(4)?,
                    enabled: r.get::<i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_webhook(&self, id: i64) -> Result<bool, StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM webhook_deliveries WHERE webhook_id = ?1",
            params![id],
        )?;
        Ok(conn.execute("DELETE FROM webhooks WHERE id = ?1", params![id])? > 0)
    }

    pub fn set_webhook_enabled(&self, id: i64, enabled: bool) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "UPDATE webhooks SET enabled = ?2 WHERE id = ?1",
            params![id, enabled as i64],
        )? > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_webhook_delivery(
        &self,
        webhook_id: i64,
        event: &str,
        event_id: i64,
        status_code: i64,
        error: &str,
        attempts: i64,
        delivered_at: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO webhook_deliveries
                (webhook_id, event, event_id, status_code, error, attempts, created_at, delivered_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                webhook_id,
                event,
                event_id,
                status_code,
                error,
                attempts,
                crate::now(),
                delivered_at
            ],
        )?;
        Ok(())
    }

    pub fn list_webhook_deliveries(
        &self,
        limit: i64,
    ) -> Result<Vec<WebhookDeliveryRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, webhook_id, event, event_id, status_code, error, attempts, created_at, delivered_at
             FROM webhook_deliveries ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(WebhookDeliveryRow {
                    id: r.get(0)?,
                    webhook_id: r.get(1)?,
                    event: r.get(2)?,
                    event_id: r.get(3)?,
                    status_code: r.get(4)?,
                    error: r.get(5)?,
                    attempts: r.get(6)?,
                    created_at: r.get(7)?,
                    delivered_at: r.get(8)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn max_audit_id(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn()
            .query_row("SELECT COALESCE(MAX(id), 0) FROM audit", [], |r| r.get(0))?)
    }

    pub fn set_client_secret(
        &self,
        client_id: &str,
        secret_hash: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "UPDATE oauth_clients SET secret_hash = ?2 WHERE id = ?1",
            params![client_id, secret_hash],
        )? > 0)
    }

    pub fn audit_after(&self, after_id: i64, limit: i64) -> Result<Vec<AuditRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, ts, event, username, remote, detail FROM audit
             WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![after_id, limit], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- invitations / email verification ----

    pub fn create_invitation(
        &self,
        token_hash: &str,
        email: &str,
        groups: &str,
        invited_by: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO invitations (token_hash, email, groups, invited_by, created_at, expires_at, used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![token_hash, email, groups, invited_by, now, now + ttl_secs],
        )?;
        Ok(())
    }

    pub fn peek_invitation(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<(String, String)>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT email, groups FROM invitations
                 WHERE token_hash = ?1 AND used_at = 0 AND expires_at > ?2",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn consume_invitation(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<(String, String)>, StoreError> {
        let conn = self.conn();
        if conn.is_mysql() {
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT email, groups FROM invitations
                     WHERE token_hash = ?1 AND used_at = 0 AND expires_at > ?2",
                    params![token_hash, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some(val) = row {
                let updated = conn.execute(
                    "UPDATE invitations SET used_at = ?2
                     WHERE token_hash = ?1 AND used_at = 0 AND expires_at > ?2",
                    params![token_hash, now],
                )?;
                if updated > 0 {
                    return Ok(Some(val));
                }
            }
            return Ok(None);
        }
        Ok(conn
            .query_row(
                "UPDATE invitations SET used_at = ?2
                 WHERE token_hash = ?1 AND used_at = 0 AND expires_at > ?2
                 RETURNING email, groups",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn list_invitations(&self) -> Result<Vec<InvitationRow>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT id, email, groups, invited_by, created_at, expires_at, used_at
             FROM invitations ORDER BY id DESC LIMIT 200",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(InvitationRow {
                    id: r.get(0)?,
                    email: r.get(1)?,
                    groups: r.get(2)?,
                    invited_by: r.get(3)?,
                    created_at: r.get(4)?,
                    expires_at: r.get(5)?,
                    used_at: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_invitation(&self, id: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn()
            .execute("DELETE FROM invitations WHERE id = ?1", params![id])?
            > 0)
    }

    pub fn put_email_verification(
        &self,
        token_hash: &str,
        user_id: i64,
        email: &str,
        now: i64,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO email_verifications (token_hash, user_id, email, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (token_hash) DO NOTHING",
            params![token_hash, user_id, email, now, now + ttl_secs],
        )?;
        Ok(())
    }

    pub fn consume_email_verification(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<(i64, String)>, StoreError> {
        let conn = self.conn();
        if conn.is_mysql() {
            let row: Option<(i64, String)> = conn
                .query_row(
                    "SELECT user_id, email FROM email_verifications
                     WHERE token_hash = ?1 AND expires_at > ?2",
                    params![token_hash, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some(val) = row {
                let deleted = conn.execute(
                    "DELETE FROM email_verifications
                     WHERE token_hash = ?1 AND expires_at > ?2",
                    params![token_hash, now],
                )?;
                if deleted > 0 {
                    return Ok(Some(val));
                }
            }
            return Ok(None);
        }
        Ok(conn
            .query_row(
                "DELETE FROM email_verifications
                 WHERE token_hash = ?1 AND expires_at > ?2
                 RETURNING user_id, email",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn set_email_verified(&self, username: &str, verified: bool) -> Result<bool, StoreError> {
        Ok(self.conn().execute(
            "UPDATE users SET email_verified = ?2, updated_at = ?3 WHERE username = ?1",
            params![username, verified as i64, crate::now()],
        )? > 0)
    }

    // ---- required actions ----

    pub fn list_required_actions(&self, user_id: i64) -> Result<Vec<String>, StoreError> {
        let conn = self.conn();
        let stmt =
            conn.prepare("SELECT action FROM required_actions WHERE user_id = ?1 ORDER BY action")?;
        let rows = stmt
            .query_map(params![user_id], |r| r.get::<String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn add_required_action(&self, user_id: i64, action: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO required_actions (user_id, action, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (user_id, action) DO NOTHING",
            params![user_id, action, crate::now()],
        )?;
        Ok(())
    }

    pub fn remove_required_action(&self, user_id: i64, action: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM required_actions WHERE user_id = ?1 AND action = ?2",
            params![user_id, action],
        )?;
        Ok(())
    }

    pub fn set_required_actions(&self, user_id: i64, actions: &[String]) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM required_actions WHERE user_id = ?1",
            params![user_id],
        )?;
        let now = crate::now();
        for action in actions {
            tx.execute(
                "INSERT INTO required_actions (user_id, action, created_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (user_id, action) DO NOTHING",
                params![user_id, action, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // ---- password history ----

    pub fn password_history_hashes(
        &self,
        user_id: i64,
        limit: i64,
    ) -> Result<Vec<String>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT password_hash FROM password_history
             WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![user_id, limit], |r| r.get::<String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn record_password_history(
        &self,
        user_id: i64,
        password_hash: &str,
        keep: i64,
    ) -> Result<(), StoreError> {
        if keep <= 0 {
            return Ok(());
        }
        let conn = self.conn();
        conn.execute(
            "INSERT INTO password_history (user_id, password_hash, created_at)
             VALUES (?1, ?2, ?3)",
            params![user_id, password_hash, crate::now()],
        )?;
        let keep_ids: Vec<i64> = conn
            .prepare(
                "SELECT id FROM password_history WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?
            .query_map(params![user_id, keep], |r| r.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if keep_ids.len() == keep as usize
            && let Some(&cutoff_id) = keep_ids.last()
        {
            conn.execute(
                "DELETE FROM password_history WHERE user_id = ?1 AND id < ?2",
                params![user_id, cutoff_id],
            )?;
        }
        Ok(())
    }

    pub fn set_password_with_history(
        &self,
        username: &str,
        new_hash: &str,
        keep: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn();
        let Some((id, old_hash)) = conn
            .query_row(
                "SELECT id, password_hash FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get::<i64>(0)?, r.get::<String>(1)?)),
            )
            .optional()?
        else {
            return Ok(false);
        };
        conn.execute(
            "UPDATE users SET password_hash = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, new_hash, crate::now()],
        )?;
        if !old_hash.is_empty() && keep > 0 {
            conn.execute(
                "INSERT INTO password_history (user_id, password_hash, created_at)
                 VALUES (?1, ?2, ?3)",
                params![id, old_hash, crate::now()],
            )?;
            let keep_ids: Vec<i64> = conn
                .prepare(
                    "SELECT id FROM password_history WHERE user_id = ?1 ORDER BY id DESC LIMIT ?2",
                )?
                .query_map(params![id, keep], |r| r.get(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if keep_ids.len() == keep as usize
                && let Some(&cutoff_id) = keep_ids.last()
            {
                conn.execute(
                    "DELETE FROM password_history WHERE user_id = ?1 AND id < ?2",
                    params![id, cutoff_id],
                )?;
            }
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    pub fn list_user_sessions_meta(
        &self,
        user_id: i64,
    ) -> Result<Vec<(String, i64, i64, i64, String, String, String)>, StoreError> {
        let conn = self.conn();
        let stmt = conn.prepare(
            "SELECT token_hash, created_at, last_seen_at, expires_at, ip, user_agent, impersonator
             FROM sessions WHERE user_id = ?1 ORDER BY last_seen_at DESC",
        )?;
        let mut rows = Vec::new();
        let mut it = stmt.query(params![user_id])?;
        while let Some(r) = it.next()? {
            let hash: Vec<u8> = r.get(0)?;
            let prefix = crypto::hex(&hash)[..12.min(hash.len() * 2)].to_string();
            rows.push((
                prefix,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ));
        }
        Ok(rows)
    }

    pub fn purge_new_state(&self, now: i64) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM email_verifications WHERE expires_at < ?1",
            params![now],
        )?;
        conn.execute(
            "DELETE FROM invitations WHERE expires_at < ?1 OR used_at > 0",
            params![now],
        )?;
        Ok(())
    }

    /// Consistent online backup (SQLite backup API) — safe to run while the
    /// service is live. `dest` must not be an existing database file.
    /// PostgreSQL deployments should use `pg_dump` instead.
    pub fn backup_to(&self, dest: &Path) -> Result<(), StoreError> {
        self.conn().backup_to(dest)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiTokenRow {
    pub id: i64,
    pub name: String,
    pub scopes: String,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_used_at: i64,
}

#[derive(Debug, Clone)]
pub struct JwtKeyRow {
    pub kid: String,
    pub seed: String,
    pub created_at: i64,
    pub retired_at: i64,
}

#[derive(Debug, Clone)]
pub struct WebhookRow {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub secret: String,
    pub events: String,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookDeliveryRow {
    pub id: i64,
    pub webhook_id: i64,
    pub event: String,
    pub event_id: i64,
    pub status_code: i64,
    pub error: String,
    pub attempts: i64,
    pub created_at: i64,
    pub delivered_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvitationRow {
    pub id: i64,
    pub email: String,
    pub groups: String,
    pub invited_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: i64,
}

/// A registered OAuth client (config-pinned or dynamically registered).
#[derive(Debug, Clone)]
pub struct Client {
    pub id: String,
    pub name: String,
    /// SHA-256 of the secret; empty = public client.
    pub secret_hash: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub allow_client_credentials: bool,
    pub allow_introspect: bool,
    pub source: String,
}

pub struct CodeGrant {
    pub user_id: i64,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: String,
    pub resource: String,
    pub nonce: String,
}

pub struct TokenInfo {
    pub client_id: String,
    pub scope: String,
    pub resource: String,
    pub expires_at: i64,
    pub user_id: Option<i64>,
    pub username: Option<String>,
}

pub enum RefreshOutcome {
    Valid(RefreshData),
    Reused,
    Invalid,
}

pub struct RefreshData {
    pub user_id: i64,
    pub client_id: String,
    pub scope: String,
    pub resource: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceTokenRow {
    pub id: i64,
    pub name: String,
    pub client_id: String,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_seen_at: i64,
}
