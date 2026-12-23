use std::cell::RefCell;
use std::path::Path;
use std::time::Duration;

use mysql::prelude::Queryable;
use postgres::NoTls;
use postgres::types::{IsNull, ToSql, Type};

use crate::store::StoreError;

/// Database parameter/column value across SQLite and PostgreSQL.
#[derive(Debug, Clone)]
pub enum DbValue {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

pub trait IntoDbValue {
    fn to_db_value(&self) -> DbValue;
}

impl IntoDbValue for str {
    fn to_db_value(&self) -> DbValue {
        DbValue::Text(self.to_owned())
    }
}
impl IntoDbValue for String {
    fn to_db_value(&self) -> DbValue {
        DbValue::Text(self.clone())
    }
}
impl IntoDbValue for i64 {
    fn to_db_value(&self) -> DbValue {
        DbValue::Int(*self)
    }
}
impl IntoDbValue for i32 {
    fn to_db_value(&self) -> DbValue {
        DbValue::Int(i64::from(*self))
    }
}
impl IntoDbValue for u32 {
    fn to_db_value(&self) -> DbValue {
        DbValue::Int(i64::from(*self))
    }
}
impl IntoDbValue for u64 {
    fn to_db_value(&self) -> DbValue {
        DbValue::Int(*self as i64)
    }
}
impl IntoDbValue for usize {
    fn to_db_value(&self) -> DbValue {
        DbValue::Int(*self as i64)
    }
}
impl IntoDbValue for bool {
    fn to_db_value(&self) -> DbValue {
        DbValue::Int(i64::from(*self))
    }
}
impl IntoDbValue for Vec<u8> {
    fn to_db_value(&self) -> DbValue {
        DbValue::Blob(self.clone())
    }
}
impl IntoDbValue for [u8] {
    fn to_db_value(&self) -> DbValue {
        DbValue::Blob(self.to_vec())
    }
}
impl<T: IntoDbValue> IntoDbValue for Option<T> {
    fn to_db_value(&self) -> DbValue {
        match self {
            Some(v) => v.to_db_value(),
            None => DbValue::Null,
        }
    }
}
impl<T: IntoDbValue + ?Sized> IntoDbValue for &T {
    fn to_db_value(&self) -> DbValue {
        (**self).to_db_value()
    }
}

pub fn param_ref<T: IntoDbValue + ?Sized>(value: &T) -> DbValue {
    value.to_db_value()
}

#[macro_export]
macro_rules! params {
    ($($x:expr),* $(,)?) => {
        vec![$( $crate::backend::param_ref(&$x) ),*]
    };
}

pub trait FromDbValue: Sized {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError>;
}
impl FromDbValue for i64 {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError> {
        match v {
            DbValue::Int(i) => Ok(*i),
            _ => Err(StoreError::Db(format!("expected int, got {v:?}"))),
        }
    }
}
impl FromDbValue for i32 {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError> {
        i64::from_db_value(v).map(|i| i as i32)
    }
}
impl FromDbValue for usize {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError> {
        i64::from_db_value(v).map(|i| i.max(0) as usize)
    }
}
impl FromDbValue for bool {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError> {
        i64::from_db_value(v).map(|i| i != 0)
    }
}
impl FromDbValue for String {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError> {
        match v {
            DbValue::Text(s) => Ok(s.clone()),
            DbValue::Null => Err(StoreError::Db("unexpected NULL".into())),
            _ => Err(StoreError::Db(format!("expected text, got {v:?}"))),
        }
    }
}
impl FromDbValue for Vec<u8> {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError> {
        match v {
            DbValue::Blob(b) => Ok(b.clone()),
            DbValue::Text(s) => {
                // D1 REST API encodes BLOB parameters as hex strings.
                if s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let mut out = Vec::with_capacity(s.len() / 2);
                    for i in (0..s.len()).step_by(2) {
                        if let Ok(byte) = u8::from_str_radix(&s[i..i + 2], 16) {
                            out.push(byte);
                        } else {
                            return Ok(s.as_bytes().to_vec());
                        }
                    }
                    Ok(out)
                } else {
                    Ok(s.as_bytes().to_vec())
                }
            }
            _ => Err(StoreError::Db(format!("expected blob, got {v:?}"))),
        }
    }
}

impl<T: FromDbValue> FromDbValue for Option<T> {
    fn from_db_value(v: &DbValue) -> Result<Self, StoreError> {
        match v {
            DbValue::Null => Ok(None),
            other => T::from_db_value(other).map(Some),
        }
    }
}

/// A result row independent of the backend driver.
#[derive(Debug, Clone)]
pub struct Row {
    vals: Vec<DbValue>,
}

impl Row {
    pub fn get<T: FromDbValue>(&self, idx: usize) -> Result<T, StoreError> {
        let v = self
            .vals
            .get(idx)
            .ok_or_else(|| StoreError::Db(format!("column index {idx} out of range")))?;
        T::from_db_value(v)
    }
}

pub trait OptionalExt<T> {
    fn optional(self) -> Result<Option<T>, StoreError>;
}
impl<T> OptionalExt<T> for Result<T, StoreError> {
    fn optional(self) -> Result<Option<T>, StoreError> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(StoreError::NoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl ToSql for DbValue {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut bytes::BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        match self {
            DbValue::Null => Ok(IsNull::Yes),
            DbValue::Int(i) => match *ty {
                Type::INT2 => (*i as i16).to_sql(ty, out),
                Type::INT4 => (*i as i32).to_sql(ty, out),
                Type::BOOL => (*i != 0).to_sql(ty, out),
                _ => i.to_sql(ty, out),
            },
            DbValue::Text(s) => s.to_sql(ty, out),
            DbValue::Blob(b) => b.to_sql(ty, out),
        }
    }
    fn accepts(_ty: &Type) -> bool {
        true
    }
    fn to_sql_checked(
        &self,
        ty: &Type,
        out: &mut bytes::BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        self.to_sql(ty, out)
    }
}

struct D1Client {
    account_id: String,
    database_id: String,
    api_token: String,
    api_base: String,
    agent: ureq::Agent,
}

impl D1Client {
    /// Execute a SQL statement via Cloudflare D1's `/raw` REST endpoint so rows are
    /// returned as positional arrays matching the exact SELECT column order.
    fn query_raw(&self, sql: &str, params: &[DbValue]) -> Result<serde_json::Value, StoreError> {
        let url = format!(
            "{}/accounts/{}/d1/database/{}/raw",
            self.api_base, self.account_id, self.database_id
        );
        let json_params: Vec<serde_json::Value> = params
            .iter()
            .map(|v| match v {
                DbValue::Null => serde_json::Value::Null,
                DbValue::Int(i) => serde_json::json!(i),
                DbValue::Text(s) => serde_json::json!(s),
                DbValue::Blob(b) => serde_json::json!(crate::crypto::hex(b)),
            })
            .collect();
        let body = if json_params.is_empty() {
            serde_json::json!({ "sql": sql })
        } else {
            serde_json::json!({ "sql": sql, "params": json_params })
        };
        let resp = self
            .agent
            .post(&url)
            .set("Authorization", &format!("Bearer {}", self.api_token))
            .set("Content-Type", "application/json")
            .send_json(body)
            .map_err(|e| StoreError::Db(format!("D1 query failed: {e}")))?;
        let val: serde_json::Value = resp
            .into_json()
            .map_err(|e| StoreError::Db(format!("D1 response decode failed: {e}")))?;
        if val.get("success").and_then(|v| v.as_bool()) != Some(true) {
            let errs = val
                .get("errors")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown D1 error".to_string());
            return Err(StoreError::Db(format!("D1 API error: {errs}")));
        }
        Ok(val)
    }
}

enum BackendKind {
    Sqlite(rusqlite::Connection),
    Postgres(Box<RefCell<postgres::Client>>),
    Mysql(mysql::Pool),
    D1(D1Client),
}

pub struct Connection {
    kind: BackendKind,
}

/// Translate SQLite `?N` placeholders and SQLite/PG idioms into MySQL `?` syntax
/// and expand the positional parameter list to match every occurrence of `?N`.
fn translate_mysql_sql(sql: &str, params: &[DbValue]) -> (String, Vec<mysql::Value>) {
    let mut s = sql.to_string();

    if let Some(pos) = s.find("ON CONFLICT") {
        let tail = &s[pos..];
        if let Some(dn_pos) = tail.find("DO NOTHING") {
            let before = s[..pos].trim_end();
            let after_nothing = &tail[dn_pos + "DO NOTHING".len()..];
            s = if let Some(rest) = before.strip_prefix("INSERT INTO") {
                format!("INSERT IGNORE INTO{rest}{after_nothing}")
            } else {
                format!("{before}{after_nothing}")
            };
        } else if let Some(upd_pos) = tail.find("DO UPDATE SET") {
            let before = s[..pos].trim_end();
            let set_clause = tail[upd_pos + "DO UPDATE SET".len()..].trim();
            let mut rewritten_set = String::with_capacity(set_clause.len() + 16);
            let mut rest = set_clause;
            while let Some(idx) = rest.find("excluded.") {
                rewritten_set.push_str(&rest[..idx]);
                let after = &rest[idx + "excluded.".len()..];
                let end = after
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after.len());
                rewritten_set.push_str("VALUES(");
                rewritten_set.push_str(&after[..end]);
                rewritten_set.push(')');
                rest = &after[end..];
            }
            rewritten_set.push_str(rest);
            s = format!("{before} ON DUPLICATE KEY UPDATE {rewritten_set}");
        }
    }

    let mut out = String::with_capacity(s.len());
    let mut expanded = Vec::with_capacity(params.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '?' {
            let mut num = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    num.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push('?');
            if let Ok(idx) = num.parse::<usize>()
                && idx >= 1
                && idx <= params.len()
            {
                expanded.push(db_value_to_mysql(&params[idx - 1]));
            }
        } else {
            out.push(c);
        }
    }
    (out, expanded)
}

fn db_value_to_mysql(v: &DbValue) -> mysql::Value {
    match v {
        DbValue::Null => mysql::Value::NULL,
        DbValue::Int(i) => mysql::Value::Int(*i),
        DbValue::Text(s) => mysql::Value::Bytes(s.as_bytes().to_vec()),
        DbValue::Blob(b) => mysql::Value::Bytes(b.clone()),
    }
}

fn mysql_value_to_db(v: mysql::Value) -> DbValue {
    match v {
        mysql::Value::NULL => DbValue::Null,
        mysql::Value::Int(i) => DbValue::Int(i),
        mysql::Value::UInt(u) => DbValue::Int(u as i64),
        mysql::Value::Float(f) => DbValue::Int(f as i64),
        mysql::Value::Double(f) => DbValue::Int(f as i64),
        mysql::Value::Bytes(b) => match String::from_utf8(b) {
            Ok(s) => DbValue::Text(s),
            Err(e) => DbValue::Blob(e.into_bytes()),
        },
        other => DbValue::Text(format!("{other:?}")),
    }
}

fn d1_value_to_db(v: &serde_json::Value) -> DbValue {
    match v {
        serde_json::Value::Null => DbValue::Null,
        serde_json::Value::Bool(b) => DbValue::Int(i64::from(*b)),
        serde_json::Value::Number(n) => DbValue::Int(n.as_i64().unwrap_or(0)),
        serde_json::Value::String(s) => DbValue::Text(s.clone()),
        serde_json::Value::Array(arr) => {
            let bytes: Option<Vec<u8>> = arr
                .iter()
                .map(|x| x.as_u64().and_then(|u| u8::try_from(u).ok()))
                .collect();
            match bytes {
                Some(b) => DbValue::Blob(b),
                None => DbValue::Text(v.to_string()),
            }
        }
        serde_json::Value::Object(_) => DbValue::Text(v.to_string()),
    }
}

fn translate_postgres_placeholders(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 8);
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '?' {
            if let Some(next) = chars.peek().copied().filter(|c| c.is_ascii_digit()) {
                let mut num = String::new();
                while let Some(d) = chars.peek().copied().filter(|c| c.is_ascii_digit()) {
                    num.push(d);
                    chars.next();
                }
                out.push('$');
                out.push_str(&num);
                let _ = next;
            } else {
                out.push('?');
            }
        } else {
            out.push(c);
        }
    }
    out
}

impl Connection {
    pub fn from_sqlite(conn: rusqlite::Connection) -> Self {
        Self {
            kind: BackendKind::Sqlite(conn),
        }
    }

    pub fn open_postgres(url: &str) -> Result<Self, StoreError> {
        let client = postgres::Client::connect(url, NoTls)
            .map_err(|e| StoreError::Db(format!("postgres connect: {e}")))?;
        Ok(Self {
            kind: BackendKind::Postgres(Box::new(RefCell::new(client))),
        })
    }

    pub fn open_mysql(url: &str) -> Result<Self, StoreError> {
        let opts = mysql::Opts::from_url(url)
            .map_err(|e| StoreError::Db(format!("mysql url invalid: {e}")))?;
        let pool =
            mysql::Pool::new(opts).map_err(|e| StoreError::Db(format!("mysql connect: {e}")))?;
        let _ = pool
            .get_conn()
            .map_err(|e| StoreError::Db(format!("mysql get_conn: {e}")))?;
        Ok(Self {
            kind: BackendKind::Mysql(pool),
        })
    }

    pub fn open_d1(
        account_id: &str,
        database_id: &str,
        api_token: &str,
        api_base: &str,
    ) -> Result<Self, StoreError> {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build();
        Ok(Self {
            kind: BackendKind::D1(D1Client {
                account_id: account_id.to_string(),
                database_id: database_id.to_string(),
                api_token: api_token.to_string(),
                api_base: api_base.trim_end_matches('/').to_string(),
                agent,
            }),
        })
    }

    pub fn is_postgres(&self) -> bool {
        matches!(self.kind, BackendKind::Postgres(_))
    }

    pub fn is_mysql(&self) -> bool {
        matches!(self.kind, BackendKind::Mysql(_))
    }

    pub fn is_d1(&self) -> bool {
        matches!(self.kind, BackendKind::D1(_))
    }

    pub fn backend_name(&self) -> &'static str {
        match self.kind {
            BackendKind::Sqlite(_) => "sqlite",
            BackendKind::Postgres(_) => "postgres",
            BackendKind::Mysql(_) => "mysql",
            BackendKind::D1(_) => "d1",
        }
    }

    fn sqlite_values(params: &[DbValue]) -> Vec<rusqlite::types::Value> {
        params
            .iter()
            .map(|v| match v {
                DbValue::Null => rusqlite::types::Value::Null,
                DbValue::Int(i) => rusqlite::types::Value::Integer(*i),
                DbValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
                DbValue::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
            })
            .collect()
    }

    fn postgres_refs(params: &[DbValue]) -> Vec<&(dyn ToSql + Sync)> {
        params.iter().map(|v| v as &(dyn ToSql + Sync)).collect()
    }

    pub fn execute<P: Into<Vec<DbValue>>>(
        &self,
        sql: &str,
        params: P,
    ) -> Result<usize, StoreError> {
        let params = params.into();
        match &self.kind {
            BackendKind::Sqlite(conn) => {
                let vals = Self::sqlite_values(&params);
                conn.execute(sql, rusqlite::params_from_iter(vals))
                    .map_err(|e| StoreError::Db(e.to_string()))
            }
            BackendKind::Postgres(client) => {
                let sql = translate_postgres_placeholders(sql);
                let refs = Self::postgres_refs(&params);
                client
                    .borrow_mut()
                    .execute(&sql, &refs)
                    .map(|n| n as usize)
                    .map_err(|e| StoreError::Db(e.to_string()))
            }
            BackendKind::Mysql(pool) => {
                let (sql, mparams) = translate_mysql_sql(sql, &params);
                let mut conn = pool.get_conn().map_err(|e| StoreError::Db(e.to_string()))?;
                conn.exec_drop(&sql, mparams)
                    .map_err(|e| StoreError::Db(e.to_string()))?;
                Ok(conn.affected_rows() as usize)
            }
            BackendKind::D1(d1) => {
                let trimmed = sql.trim();
                if trimmed.eq_ignore_ascii_case("BEGIN")
                    || trimmed.eq_ignore_ascii_case("COMMIT")
                    || trimmed.eq_ignore_ascii_case("ROLLBACK")
                {
                    return Ok(0);
                }
                let resp = d1.query_raw(sql, &params)?;
                let changes = resp
                    .get("result")
                    .and_then(|r| r.as_array())
                    .and_then(|a| a.first())
                    .and_then(|first| first.get("meta"))
                    .and_then(|m| m.get("changes"))
                    .and_then(|c| c.as_u64())
                    .unwrap_or(0);
                Ok(changes as usize)
            }
        }
    }

    pub fn execute_batch(&self, sql: &str) -> Result<(), StoreError> {
        match &self.kind {
            BackendKind::Sqlite(conn) => conn
                .execute_batch(sql)
                .map_err(|e| StoreError::Db(e.to_string())),
            BackendKind::Postgres(client) => client
                .borrow_mut()
                .batch_execute(sql)
                .map_err(|e| StoreError::Db(e.to_string())),
            BackendKind::Mysql(pool) => {
                let mut conn = pool.get_conn().map_err(|e| StoreError::Db(e.to_string()))?;
                for stmt in sql.split(';') {
                    let s = stmt.trim();
                    if s.is_empty() {
                        continue;
                    }
                    conn.query_drop(s)
                        .map_err(|e| StoreError::Db(format!("mysql batch `{s}`: {e}")))?;
                }
                Ok(())
            }
            BackendKind::D1(d1) => {
                for stmt in sql.split(';') {
                    let s = stmt.trim();
                    if s.is_empty()
                        || s.eq_ignore_ascii_case("BEGIN")
                        || s.eq_ignore_ascii_case("COMMIT")
                        || s.eq_ignore_ascii_case("ROLLBACK")
                    {
                        continue;
                    }
                    d1.query_raw(s, &[])?;
                }
                Ok(())
            }
        }
    }

    fn query_all<P: Into<Vec<DbValue>>>(
        &self,
        sql: &str,
        params: P,
    ) -> Result<Vec<Row>, StoreError> {
        let params = params.into();
        match &self.kind {
            BackendKind::Sqlite(conn) => {
                let vals = Self::sqlite_values(&params);
                let mut stmt = conn
                    .prepare(sql)
                    .map_err(|e| StoreError::Db(e.to_string()))?;
                let col_count = stmt.column_count();
                let mut out = Vec::new();
                let mut rows = stmt
                    .query(rusqlite::params_from_iter(vals))
                    .map_err(|e| StoreError::Db(e.to_string()))?;
                while let Some(row) = rows.next().map_err(|e| StoreError::Db(e.to_string()))? {
                    let mut vals = Vec::with_capacity(col_count);
                    for i in 0..col_count {
                        let v = match row.get_ref(i).map_err(|e| StoreError::Db(e.to_string()))? {
                            rusqlite::types::ValueRef::Null => DbValue::Null,
                            rusqlite::types::ValueRef::Integer(i) => DbValue::Int(i),
                            rusqlite::types::ValueRef::Real(f) => DbValue::Int(f as i64),
                            rusqlite::types::ValueRef::Text(b) => {
                                DbValue::Text(String::from_utf8_lossy(b).into_owned())
                            }
                            rusqlite::types::ValueRef::Blob(b) => DbValue::Blob(b.to_vec()),
                        };
                        vals.push(v);
                    }
                    out.push(Row { vals });
                }
                Ok(out)
            }
            BackendKind::Postgres(client) => {
                let sql = translate_postgres_placeholders(sql);
                let refs = Self::postgres_refs(&params);
                let rows = client
                    .borrow_mut()
                    .query(&sql, &refs)
                    .map_err(|e| StoreError::Db(e.to_string()))?;
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let mut vals = Vec::with_capacity(row.columns().len());
                    for (i, col) in row.columns().iter().enumerate() {
                        let ty = col.type_();
                        let v = match *ty {
                            Type::BOOL => row
                                .try_get::<usize, Option<bool>>(i)
                                .map_err(|e| StoreError::Db(e.to_string()))?
                                .map(|b| DbValue::Int(i64::from(b)))
                                .unwrap_or(DbValue::Null),
                            Type::INT2 => row
                                .try_get::<usize, Option<i16>>(i)
                                .map_err(|e| StoreError::Db(e.to_string()))?
                                .map(|x| DbValue::Int(i64::from(x)))
                                .unwrap_or(DbValue::Null),
                            Type::INT4 => row
                                .try_get::<usize, Option<i32>>(i)
                                .map_err(|e| StoreError::Db(e.to_string()))?
                                .map(|x| DbValue::Int(i64::from(x)))
                                .unwrap_or(DbValue::Null),
                            Type::INT8 => row
                                .try_get::<usize, Option<i64>>(i)
                                .map_err(|e| StoreError::Db(e.to_string()))?
                                .map(DbValue::Int)
                                .unwrap_or(DbValue::Null),
                            Type::BYTEA => row
                                .try_get::<usize, Option<Vec<u8>>>(i)
                                .map_err(|e| StoreError::Db(e.to_string()))?
                                .map(DbValue::Blob)
                                .unwrap_or(DbValue::Null),
                            _ => row
                                .try_get::<usize, Option<String>>(i)
                                .map_err(|e| StoreError::Db(e.to_string()))?
                                .map(DbValue::Text)
                                .unwrap_or(DbValue::Null),
                        };
                        vals.push(v);
                    }
                    out.push(Row { vals });
                }
                Ok(out)
            }
            BackendKind::Mysql(pool) => {
                let (mut msql, mparams) = translate_mysql_sql(sql, &params);
                let mut conn = pool.get_conn().map_err(|e| StoreError::Db(e.to_string()))?;
                if let Some(ret_pos) = msql.find("RETURNING id") {
                    let trimmed_after = msql[ret_pos + "RETURNING id".len()..].trim();
                    if trimmed_after.is_empty() && msql.trim_start().starts_with("INSERT") {
                        msql.truncate(ret_pos);
                        conn.exec_drop(&msql, mparams)
                            .map_err(|e| StoreError::Db(e.to_string()))?;
                        let id = conn.last_insert_id() as i64;
                        return Ok(vec![Row {
                            vals: vec![DbValue::Int(id)],
                        }]);
                    }
                }
                let rows: Vec<mysql::Row> = conn
                    .exec(&msql, mparams)
                    .map_err(|e| StoreError::Db(e.to_string()))?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let vals = r.unwrap().into_iter().map(mysql_value_to_db).collect();
                    out.push(Row { vals });
                }
                Ok(out)
            }
            BackendKind::D1(d1) => {
                let resp = d1.query_raw(sql, &params)?;
                let rows = resp
                    .get("result")
                    .and_then(|r| r.as_array())
                    .and_then(|a| a.first())
                    .and_then(|first| first.get("results"))
                    .and_then(|r| r.get("rows"))
                    .and_then(|r| r.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    if let Some(arr) = row.as_array() {
                        let vals: Vec<DbValue> = arr.iter().map(d1_value_to_db).collect();
                        out.push(Row { vals });
                    }
                }
                Ok(out)
            }
        }
    }

    pub fn query_row<P, F, T>(&self, sql: &str, params: P, f: F) -> Result<T, StoreError>
    where
        P: Into<Vec<DbValue>>,
        F: FnOnce(&Row) -> Result<T, StoreError>,
    {
        let rows = self.query_all(sql, params)?;
        let row = rows.into_iter().next().ok_or(StoreError::NoRows)?;
        f(&row)
    }

    pub fn prepare<'a>(&'a self, sql: &str) -> Result<Stmt<'a>, StoreError> {
        Ok(Stmt {
            conn: self,
            sql: sql.to_owned(),
        })
    }

    pub fn transaction(&mut self) -> Result<Tx<'_>, StoreError> {
        match &self.kind {
            BackendKind::Mysql(pool) => {
                let mut conn = pool.get_conn().map_err(|e| StoreError::Db(e.to_string()))?;
                conn.query_drop("BEGIN")
                    .map_err(|e| StoreError::Db(e.to_string()))?;
                Ok(Tx {
                    conn: self,
                    mysql_conn: Some(RefCell::new(conn)),
                    committed: false,
                })
            }
            BackendKind::D1(_) => Ok(Tx {
                conn: self,
                mysql_conn: None,
                committed: false,
            }),
            BackendKind::Sqlite(_) | BackendKind::Postgres(_) => {
                self.execute_batch("BEGIN")?;
                Ok(Tx {
                    conn: self,
                    mysql_conn: None,
                    committed: false,
                })
            }
        }
    }

    pub fn backup_to(&self, dest: &Path) -> Result<(), StoreError> {
        match &self.kind {
            BackendKind::Sqlite(src) => {
                let mut dst =
                    rusqlite::Connection::open(dest).map_err(|e| StoreError::Db(e.to_string()))?;
                use rusqlite::backup::Backup;
                Backup::new(src, &mut dst)
                    .map_err(|e| StoreError::Db(e.to_string()))?
                    .run_to_completion(64, std::time::Duration::from_millis(20), None)
                    .map_err(|e| StoreError::Db(e.to_string()))?;
                Ok(())
            }
            BackendKind::Postgres(_) | BackendKind::Mysql(_) | BackendKind::D1(_) => {
                Err(StoreError::Other(anyhow::anyhow!(
                    "in-process backup is SQLite-only; use native database backup tools for {}",
                    self.backend_name()
                )))
            }
        }
    }
}

pub struct Stmt<'a> {
    conn: &'a Connection,
    sql: String,
}

impl Stmt<'_> {
    pub fn query<P: Into<Vec<DbValue>>>(&self, params: P) -> Result<Rows, StoreError> {
        let rows = self.conn.query_all(&self.sql, params)?;
        Ok(Rows {
            it: rows.into_iter(),
        })
    }

    pub fn query_map<P, F, T>(&self, params: P, f: F) -> Result<MappedRows<F, T>, StoreError>
    where
        P: Into<Vec<DbValue>>,
        F: FnMut(&Row) -> Result<T, StoreError>,
    {
        let rows = self.conn.query_all(&self.sql, params)?;
        Ok(MappedRows {
            it: rows.into_iter(),
            f,
            _marker: std::marker::PhantomData,
        })
    }
}

pub struct Rows {
    it: std::vec::IntoIter<Row>,
}

impl Rows {
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Row>, StoreError> {
        Ok(self.it.next())
    }
}

pub struct MappedRows<F, T> {
    it: std::vec::IntoIter<Row>,
    f: F,
    _marker: std::marker::PhantomData<T>,
}

impl<F, T> Iterator for MappedRows<F, T>
where
    F: FnMut(&Row) -> Result<T, StoreError>,
{
    type Item = Result<T, StoreError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.it.next().map(|r| (self.f)(&r))
    }
}

pub struct Tx<'a> {
    conn: &'a Connection,
    mysql_conn: Option<RefCell<mysql::PooledConn>>,
    committed: bool,
}

impl Tx<'_> {
    pub fn execute<P: Into<Vec<DbValue>>>(
        &self,
        sql: &str,
        params: P,
    ) -> Result<usize, StoreError> {
        if let Some(ref mconn) = self.mysql_conn {
            let params = params.into();
            let (msql, mparams) = translate_mysql_sql(sql, &params);
            let mut c = mconn.borrow_mut();
            c.exec_drop(&msql, mparams)
                .map_err(|e| StoreError::Db(e.to_string()))?;
            return Ok(c.affected_rows() as usize);
        }
        self.conn.execute(sql, params)
    }

    pub fn commit(mut self) -> Result<(), StoreError> {
        self.committed = true;
        if let Some(ref mconn) = self.mysql_conn {
            return mconn
                .borrow_mut()
                .query_drop("COMMIT")
                .map_err(|e| StoreError::Db(e.to_string()));
        }
        if self.conn.is_d1() {
            return Ok(());
        }
        self.conn.execute_batch("COMMIT")
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(ref mconn) = self.mysql_conn {
            let _ = mconn.borrow_mut().query_drop("ROLLBACK");
            return;
        }
        if self.conn.is_d1() {
            return;
        }
        let _ = self.conn.execute_batch("ROLLBACK");
    }
}
