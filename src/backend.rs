use std::cell::RefCell;
use std::path::Path;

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

enum BackendKind {
    Sqlite(rusqlite::Connection),
    Postgres(Box<RefCell<postgres::Client>>),
}

pub struct Connection {
    kind: BackendKind,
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

    pub fn is_postgres(&self) -> bool {
        matches!(self.kind, BackendKind::Postgres(_))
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
        self.execute_batch("BEGIN")?;
        Ok(Tx { conn: self })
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
            BackendKind::Postgres(_) => Err(StoreError::Other(anyhow::anyhow!(
                "in-process backup is SQLite-only; use pg_dump for PostgreSQL"
            ))),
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
}

impl Tx<'_> {
    pub fn execute<P: Into<Vec<DbValue>>>(
        &self,
        sql: &str,
        params: P,
    ) -> Result<usize, StoreError> {
        self.conn.execute(sql, params)
    }

    pub fn commit(self) -> Result<(), StoreError> {
        self.conn.execute_batch("COMMIT")
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        let _ = self.conn.execute_batch("ROLLBACK");
    }
}
