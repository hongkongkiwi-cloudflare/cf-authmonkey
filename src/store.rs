use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::crypto;
use crate::db;

/// Failed attempts within this window count towards a lockout.
pub const THROTTLE_WINDOW_SECS: i64 = 900;
/// Number of failed attempts before lockouts start.
pub const THROTTLE_THRESHOLD: i64 = 5;
const THROTTLE_LOCK_BASE_SECS: i64 = 15;
const THROTTLE_LOCK_MAX_SECS: i64 = 900;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
    #[error("username already exists")]
    UsernameTaken,
}

#[derive(Debug, Clone)]
pub struct UserAuth {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub display_name: String,
    pub email: String,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserRow {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub enabled: bool,
    pub created_at: i64,
    pub groups: Vec<String>,
}

fn backoff_secs(fail_count: i64) -> i64 {
    let exp = (fail_count - THROTTLE_THRESHOLD).clamp(0, 6) as u32;
    (THROTTLE_LOCK_BASE_SECS * (1i64 << exp)).min(THROTTLE_LOCK_MAX_SECS)
}

fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(ffi, Some(_))
            if ffi.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
    ) || e
        .to_string()
        .contains("UNIQUE constraint failed: users.username")
}

/// All state lives in SQLite behind one mutex. Statements are short, and the
/// only slow work (Argon2) runs outside the lock, so blocking the executor
/// briefly is fine at this scale. The guard is !Send, so the compiler
/// refuses to hold it across an await point.
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Mutex::new(db::open(path)?),
        })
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
        let res = self.conn().query_row(
            "INSERT INTO users (username, password_hash, display_name, email, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5) RETURNING id",
            params![username, password_hash, display_name, email, now],
            |r| r.get::<_, i64>(0),
        );
        match res {
            Ok(id) => Ok(id),
            Err(e) if is_unique_violation(&e) => Err(StoreError::UsernameTaken),
            Err(e) => Err(e.into()),
        }
    }

    pub fn find_user(&self, username: &str) -> Result<Option<UserAuth>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, username, password_hash, display_name, email, enabled
                 FROM users WHERE username = ?1",
                params![username],
                |r| {
                    Ok(UserAuth {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        display_name: r.get(3)?,
                        email: r.get(4)?,
                        enabled: r.get::<_, i64>(5)? != 0,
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

    pub fn find_user_by_id(&self, id: i64) -> Result<Option<UserAuth>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, username, password_hash, display_name, email, enabled
                 FROM users WHERE id = ?1",
                params![id],
                |r| {
                    Ok(UserAuth {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        display_name: r.get(3)?,
                        email: r.get(4)?,
                        enabled: r.get::<_, i64>(5)? != 0,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_enabled(&self, username: &str, enabled: bool) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "UPDATE users SET enabled = ?2, updated_at = ?3 WHERE username = ?1",
            params![username, enabled as i64, crate::now()],
        )?;
        Ok(n > 0)
    }

    pub fn delete_user(&self, username: &str) -> Result<bool, StoreError> {
        let n = self
            .conn()
            .execute("DELETE FROM users WHERE username = ?1", params![username])?;
        Ok(n > 0)
    }

    pub fn add_group(&self, username: &str, group: &str) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT OR IGNORE INTO groups (name) VALUES (?1)",
            params![group],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO user_groups (user_id, group_id)
             SELECT u.id, g.id FROM users u, groups g WHERE u.username = ?1 AND g.name = ?2",
            params![username, group],
        )?;
        Ok(())
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT username, display_name, email, enabled, created_at
             FROM users ORDER BY username",
        )?;
        let mut base = Vec::new();
        let mut it = stmt.query([])?;
        while let Some(r) = it.next()? {
            base.push((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, i64>(4)?,
            ));
        }
        drop(it);
        drop(stmt);
        let mut rows = Vec::with_capacity(base.len());
        for (username, display_name, email, enabled, created_at) in base {
            let mut groups = Vec::new();
            let mut g = conn.prepare(
                "SELECT g.name FROM user_groups ug
                 JOIN groups g ON g.id = ug.group_id
                 JOIN users u ON u.id = ug.user_id
                 WHERE u.username = ?1 ORDER BY g.name",
            )?;
            let mut git = g.query(params![username])?;
            while let Some(gr) = git.next()? {
                groups.push(gr.get::<_, String>(0)?);
            }
            rows.push(UserRow {
                username,
                display_name,
                email,
                enabled,
                created_at,
                groups,
            });
        }
        Ok(rows)
    }

    // ---- sessions ----

    pub fn create_session(
        &self,
        user_id: i64,
        token_hash: &[u8],
        now: i64,
        ttl_secs: i64,
    ) -> Result<String, StoreError> {
        let csrf = crypto::hex(&crypto::random_token()?);
        self.conn().execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?4)",
            params![token_hash.to_vec(), user_id, csrf, now, now + ttl_secs],
        )?;
        Ok(csrf)
    }

    /// Resolve a session token digest to its user, if the session is alive
    /// and the user is enabled. Disabled users fail closed mid-session.
    pub fn session_user(
        &self,
        token_hash: &[u8],
        now: i64,
    ) -> Result<Option<SessionUser>, StoreError> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT s.user_id, u.username, u.display_name, u.email
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2 AND u.enabled = 1",
                params![token_hash.to_vec(), now],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        SessionUser {
                            username: r.get(1)?,
                            display_name: r.get(2)?,
                            email: r.get(3)?,
                            groups: Vec::new(),
                        },
                    ))
                },
            )
            .optional()?;
        let Some((user_id, mut user)) = row else {
            return Ok(None);
        };
        let mut g = conn.prepare(
            "SELECT g.name FROM user_groups ug
             JOIN groups g ON g.id = ug.group_id
             WHERE ug.user_id = ?1 ORDER BY g.name",
        )?;
        let mut git = g.query(params![user_id])?;
        while let Some(gr) = git.next()? {
            user.groups.push(gr.get::<_, String>(0)?);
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
            "INSERT OR IGNORE INTO linked_accounts (source, subject, user_id, email, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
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

    /// Local user created by an upstream login: `password_hash` stays empty,
    /// which no password login can ever satisfy.
    pub fn create_oauth_user(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
    ) -> Result<i64, StoreError> {
        let now = crate::now();
        let res = self.conn().query_row(
            "INSERT INTO users (username, password_hash, display_name, email, created_at, updated_at)
             VALUES (?1, '', ?2, ?3, ?4, ?4) RETURNING id",
            params![username, display_name, email, now],
            |r| r.get::<_, i64>(0),
        );
        match res {
            Ok(id) => Ok(id),
            Err(e) if is_unique_violation(&e) => Err(StoreError::UsernameTaken),
            Err(e) => Err(e.into()),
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
                let lock = if n >= THROTTLE_THRESHOLD {
                    now + backoff_secs(n)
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
}
