//! 以二进制键保存运行配置和状态，经原生事务提供原子变更

mod batch;
mod frp_certificates;
mod geox;

use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use std::borrow::Cow;

const MAX_NAMESPACE_BYTES: usize = 64;
const MAX_KEY_BYTES: usize = 512;
const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_LIST_BYTES: usize = 128 * 1024 * 1024;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS runtime_state (
    namespace VARBINARY(64) NOT NULL,
    state_key VARBINARY(512) NOT NULL,
    state_value LONGBLOB NOT NULL,
    PRIMARY KEY(namespace,state_key)
);
"#;

const GET: &str = "SELECT state_value FROM runtime_state WHERE namespace=? AND state_key=?";
const LOCK: &str =
    "SELECT state_value FROM runtime_state WHERE namespace=? AND state_key=? FOR UPDATE";
const INSERT: &str = "INSERT INTO runtime_state(namespace,state_key,state_value) VALUES(?,?,?)";
const DELETE: &str = "DELETE FROM runtime_state WHERE namespace=? AND state_key=?";
const UPDATE: &str = "UPDATE runtime_state SET state_value=? WHERE namespace=? AND state_key=?";
const LIST: &str = concat!(
    "SELECT state_key,state_value FROM runtime_state ",
    "WHERE namespace=? AND state_key>=? AND state_key<? ORDER BY state_key LIMIT ?"
);

macro_rules! upsert {
    (question, $value:literal) => {
        concat!(
            "INSERT INTO runtime_state(namespace,state_key,state_value) VALUES(?,?,?) ",
            "ON CONFLICT(namespace,state_key) DO UPDATE SET state_value=",
            $value
        )
    };
    (postgres, $value:literal) => {
        concat!(
            "INSERT INTO runtime_state(namespace,state_key,state_value) VALUES($1,$2,$3) ",
            "ON CONFLICT(namespace,state_key) DO UPDATE SET state_value=",
            $value
        )
    };
    (mysql, $value:literal) => {
        concat!(
            "INSERT INTO runtime_state(namespace,state_key,state_value) VALUES(?,?,?) ",
            "ON DUPLICATE KEY UPDATE state_value=",
            $value
        )
    };
}

/// 类型选取同时用于实际建表和目录核验，键比较始终遵循字节顺序
pub(super) fn table_ddl(backend: Backend, statement: &str) -> Cow<'_, str> {
    if statement.split_once('(').map(|(table, _)| table.trim())
        != Some("CREATE TABLE IF NOT EXISTS runtime_state")
    {
        return Cow::Borrowed(statement);
    }
    let binary = match backend {
        Backend::Mysql => return Cow::Borrowed(statement),
        Backend::Sqlite => "BLOB",
        Backend::Postgres => "BYTEA",
    };
    Cow::Owned(
        statement
            .replace("VARBINARY(64)", binary)
            .replace("VARBINARY(512)", binary)
            .replace("LONGBLOB", binary),
    )
}

impl Database {
    /// 按命名空间及完整键读取二进制值，缺少记录时返回空值
    pub async fn runtime_value(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        validate_key(namespace, key)?;
        let statement = self.sql(GET);
        Ok(native_read!(self, pool, {
            sqlx::query_scalar::<_, Vec<u8>>(sqlx::AssertSqlSafe(&*statement))
                .bind(namespace.as_bytes())
                .bind(key.as_bytes())
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 插入或替换完整二进制值，单值上限为 16 MiB
    pub async fn set_runtime_value(&self, namespace: &str, key: &str, value: &[u8]) -> Result<()> {
        validate_write(namespace, key, value)?;
        let statement = self.runtime_upsert(false);
        native_write!(self, Lane::Management, connection, {
            sqlx::query(statement)
                .bind(namespace.as_bytes())
                .bind(key.as_bytes())
                .bind(value)
                .execute(connection)
                .await?;
            Ok(())
        })
    }

    /// 幂等删除指定记录，重复删除也成功
    pub async fn remove_runtime_value(&self, namespace: &str, key: &str) -> Result<()> {
        validate_key(namespace, key)?;
        let statement = self.sql(DELETE);
        native_write!(self, Lane::Management, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(namespace.as_bytes())
                .bind(key.as_bytes())
                .execute(connection)
                .await?;
            Ok(())
        })
    }

    /// 原子获取已保存值，缺少记录时写入并返回调用方提供的初始值
    pub async fn runtime_value_or_initialize(
        &self,
        namespace: &str,
        key: &str,
        value: &[u8],
    ) -> Result<Vec<u8>> {
        validate_write(namespace, key, value)?;
        let mut tx = self.begin_native_write().await?;
        // 冲突时对现有行执行无变化更新，持锁读取同一行直至事务完成。
        self.upsert_runtime_value_in(&mut tx, namespace, key, value, true)
            .await?;
        let selected = self
            .runtime_value_in(&mut tx, namespace, key)
            .await?
            .context("已初始化的运行状态记录缺失")?;
        tx.commit().await?;
        Ok(selected)
    }

    /// 比较旧值后原子插入、更新或删除，空旧值表示记录必须缺失
    /// 返回假表示当前状态不匹配，连接和事务错误由调用方处理
    pub async fn compare_runtime_value(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        value: Option<&[u8]>,
    ) -> Result<bool> {
        validate_write(namespace, key, value.unwrap_or_default())?;
        if let Some(expected) = expected {
            let mut tx = self.begin_native_write().await?;
            let current = self.runtime_value_in(&mut tx, namespace, key).await?;
            if current.as_deref() != Some(expected) {
                return Ok(false);
            }
            self.replace_runtime_value_in(&mut tx, namespace, key, value)
                .await?;
            tx.commit().await?;
            return Ok(true);
        }
        let Some(value) = value else {
            return Ok(self.runtime_value(namespace, key).await?.is_none());
        };
        let statement = self.sql(INSERT);
        native_write!(self, Lane::Management, connection, {
            let result = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(namespace.as_bytes())
                .bind(key.as_bytes())
                .bind(value)
                .execute(connection)
                .await;
            match result {
                Ok(_) => Ok(true),
                Err(error)
                    if error
                        .as_database_error()
                        .is_some_and(|db| db.is_unique_violation()) =>
                {
                    Ok(false)
                }
                Err(error) => Err(error.into()),
            }
        })
    }

    /// 按键的字节顺序列出命名空间，返回值遵循前缀查询上限
    pub async fn runtime_entries(&self, namespace: &str) -> Result<Vec<(String, Vec<u8>)>> {
        self.runtime_values_with_prefix(namespace, "").await
    }

    /// 使用主键范围匹配精确字节前缀，空前缀读取整个命名空间
    /// 超过 100000 条或 128 MiB 时返回错误
    pub async fn runtime_values_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        validate_namespace(namespace)?;
        ensure!(prefix.len() <= MAX_KEY_BYTES, "运行状态键前缀过长");
        let lower = prefix.as_bytes();
        let mut upper = lower.to_vec();
        if let Some(last) = upper.last_mut() {
            // UTF-8 字节不可能为 0xff，可以直接取得这个前缀的排他上界。
            *last += 1;
        } else {
            upper.push(0xff);
        }
        let statement = self.sql(LIST);
        let mut values = Vec::new();
        let mut remaining = MAX_LIST_BYTES;
        native_read!(self, pool, {
            let mut rows =
                sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>(sqlx::AssertSqlSafe(&*statement))
                    .bind(namespace.as_bytes())
                    .bind(lower)
                    .bind(upper.as_slice())
                    .bind((MAX_ENTRIES + 1) as i64)
                    .fetch(pool);
            while let Some((key, value)) = rows.try_next().await? {
                ensure!(values.len() < MAX_ENTRIES, "运行状态列表超过记录数上限");
                remaining = remaining
                    .checked_sub(key.len().saturating_add(value.len()))
                    .context("运行状态列表超过字节上限")?;
                values.push((
                    String::from_utf8(key).context("运行状态键不是 UTF-8")?,
                    value,
                ));
            }
        });
        Ok(values)
    }

    /// 复用调用方事务保存单条运行状态，事务提交责任由调用方持有
    pub(crate) async fn set_runtime_value_in(
        &self,
        tx: &mut NativeTransaction,
        namespace: &str,
        key: &str,
        value: &[u8],
    ) -> Result<()> {
        validate_write(namespace, key, value)?;
        self.upsert_runtime_value_in(tx, namespace, key, value, false)
            .await
    }

    fn runtime_upsert(&self, keep_existing: bool) -> &'static str {
        match (self.backend, keep_existing) {
            (Backend::Sqlite, false) => upsert!(question, "excluded.state_value"),
            (Backend::Sqlite, true) => upsert!(question, "runtime_state.state_value"),
            (Backend::Postgres, false) => upsert!(postgres, "excluded.state_value"),
            (Backend::Postgres, true) => upsert!(postgres, "runtime_state.state_value"),
            (Backend::Mysql, false) => upsert!(mysql, "VALUES(state_value)"),
            (Backend::Mysql, true) => upsert!(mysql, "runtime_state.state_value"),
        }
    }

    async fn upsert_runtime_value_in(
        &self,
        tx: &mut NativeTransaction,
        namespace: &str,
        key: &str,
        value: &[u8],
        keep_existing: bool,
    ) -> Result<()> {
        let statement = self.runtime_upsert(keep_existing);
        native_transaction!(tx, connection, {
            sqlx::query(statement)
                .bind(namespace.as_bytes())
                .bind(key.as_bytes())
                .bind(value)
                .execute(connection)
                .await?;
        });
        Ok(())
    }

    /// 在调用方写事务内锁定并读取当前值，SQLite 写事务已持有唯一写权
    pub(crate) async fn runtime_value_in(
        &self,
        tx: &mut NativeTransaction,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Vec<u8>>> {
        validate_key(namespace, key)?;
        let statement = self.sql(match self.backend {
            Backend::Sqlite => GET,
            Backend::Mysql | Backend::Postgres => LOCK,
        });
        Ok(native_transaction!(tx, connection, {
            sqlx::query_scalar::<_, Vec<u8>>(sqlx::AssertSqlSafe(&*statement))
                .bind(namespace.as_bytes())
                .bind(key.as_bytes())
                .fetch_optional(connection)
                .await?
        }))
    }

    async fn replace_runtime_value_in(
        &self,
        tx: &mut NativeTransaction,
        namespace: &str,
        key: &str,
        value: Option<&[u8]>,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            match value {
                Some(value) => {
                    sqlx::query(sqlx::AssertSqlSafe(self.sql(UPDATE)))
                        .bind(value)
                        .bind(namespace.as_bytes())
                        .bind(key.as_bytes())
                        .execute(connection)
                        .await?
                }
                None => {
                    sqlx::query(sqlx::AssertSqlSafe(self.sql(DELETE)))
                        .bind(namespace.as_bytes())
                        .bind(key.as_bytes())
                        .execute(connection)
                        .await?
                }
            };
        });
        Ok(())
    }
}

fn validate_namespace(namespace: &str) -> Result<()> {
    ensure!(
        !namespace.is_empty() && namespace.len() <= MAX_NAMESPACE_BYTES,
        "运行状态命名空间长度无效"
    );
    Ok(())
}

fn validate_key(namespace: &str, key: &str) -> Result<()> {
    validate_namespace(namespace)?;
    ensure!(
        !key.is_empty() && key.len() <= MAX_KEY_BYTES,
        "运行状态键长度无效"
    );
    Ok(())
}

fn validate_write(namespace: &str, key: &str, value: &[u8]) -> Result<()> {
    validate_key(namespace, key)?;
    ensure!(value.len() <= MAX_VALUE_BYTES, "运行状态值超过 16 MiB");
    Ok(())
}
