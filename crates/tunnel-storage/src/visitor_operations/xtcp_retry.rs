//! 在访问授权事务内存储 XTCP 的恢复探测策略。

use crate::{
    Database,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::{ColumnIndex, Decode, Row, Type};
use tunnel_protocol::managed_visitors::XtcpRetryPolicy;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS managed_visitor_xtcp_retry (
    owner VARCHAR(40) NOT NULL,
    path VARCHAR(128) NOT NULL,
    visitor VARCHAR(36) NOT NULL,
    direct_timeout_ms BIGINT NOT NULL CHECK(direct_timeout_ms BETWEEN 100 AND 3000),
    min_retry_interval_seconds BIGINT NOT NULL CHECK(min_retry_interval_seconds BETWEEN 1 AND 3600),
    max_retries_per_hour BIGINT NOT NULL CHECK(max_retries_per_hour BETWEEN 1 AND 60),
    PRIMARY KEY(owner,path,visitor),
    FOREIGN KEY(owner,path,visitor) REFERENCES visitor_access(owner,path,visitor) ON DELETE CASCADE
);
"#;

/// 从访问端配置读取持久化的 XTCP 重试参数
pub(super) fn read_policy<R: Row>(row: &R) -> sqlx::Result<Option<XtcpRetryPolicy>>
where
    for<'r> &'r str: ColumnIndex<R>,
    for<'r> i64: Decode<'r, R::Database> + Type<R::Database>,
    for<'r> Option<i64>: Decode<'r, R::Database> + Type<R::Database>,
{
    let Some(timeout) = row.try_get::<Option<i64>, _>("direct_timeout_ms")? else {
        return Ok(None);
    };
    let interval: i64 = row.try_get("min_retry_interval_seconds")?;
    let limit: i64 = row.try_get("max_retries_per_hour")?;
    let read = || -> Result<XtcpRetryPolicy> {
        let policy = XtcpRetryPolicy {
            direct_timeout_ms: timeout.try_into()?,
            min_retry_interval_seconds: interval.try_into()?,
            max_retries_per_hour: limit.try_into()?,
        };
        ensure!(policy.valid(), "数据库中的 XTCP 重试策略无效");
        Ok(policy)
    };
    read().map(Some).map_err(|error| sqlx::Error::ColumnDecode {
        index: "xtcp_retry".into(),
        source: error.into(),
    })
}

impl Database {
    /// 在调用方事务中保存或移除访问端的 XTCP 重试参数
    pub(super) async fn save_xtcp_retry(
        &self,
        tx: &mut NativeTransaction,
        (owner, path, visitor): (&str, &str, &str),
        policy: Option<XtcpRetryPolicy>,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM managed_visitor_xtcp_retry WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(path)
            .bind(visitor)
            .execute(&mut *connection)
            .await?;
            if let Some(policy) = policy {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO managed_visitor_xtcp_retry(owner,path,visitor,direct_timeout_ms,\
                     min_retry_interval_seconds,max_retries_per_hour) VALUES(?,?,?,?,?,?)",
                )))
                .bind(owner)
                .bind(path)
                .bind(visitor)
                .bind(i64::from(policy.direct_timeout_ms))
                .bind(i64::from(policy.min_retry_interval_seconds))
                .bind(i64::from(policy.max_retries_per_hour))
                .execute(connection)
                .await?;
            }
        });
        Ok(())
    }
}
