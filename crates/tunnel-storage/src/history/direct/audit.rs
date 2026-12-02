//! 提供端独立上报仅用于核对。历史字节仍由访问端累计水位归集。

use super::DirectTransfer;
use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::QueryBuilder;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS flow_direct_provider_audit (
    access_id VARCHAR(36) PRIMARY KEY, provider_bytes_up BIGINT NOT NULL,
    provider_bytes_down BIGINT NOT NULL, compared BIGINT NOT NULL,
    FOREIGN KEY(access_id) REFERENCES flow_direct_transfers(access_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS flow_direct_audit_history (
    period VARCHAR(8) NOT NULL, owner VARCHAR(40) NOT NULL, device VARCHAR(36) NOT NULL,
    bucket BIGINT NOT NULL, matched BIGINT NOT NULL, mismatched BIGINT NOT NULL,
    PRIMARY KEY(period,owner,device,bucket)
);
"#;

impl Database {
    pub async fn record_direct_provider_audit(
        &self,
        transfer: &DirectTransfer<'_>,
        (up, down): (i64, i64),
    ) -> Result<()> {
        let mut tx = self.begin_native_traffic_write().await?;
        self.record_provider_final(&mut tx, transfer, (up, down))
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn record_provider_final(
        &self,
        tx: &mut NativeTransaction,
        transfer: &DirectTransfer<'_>,
        (up, down): (i64, i64),
    ) -> Result<()> {
        let id = transfer.access_id.to_string();
        let select = match self.backend {
            Backend::Sqlite => {
                "SELECT started_at,finished,bytes_up,bytes_down FROM flow_direct_transfers WHERE access_id=? AND owner=? AND device=?"
            }
            _ => {
                "SELECT started_at,finished,bytes_up,bytes_down FROM flow_direct_transfers WHERE access_id=? AND owner=? AND device=? FOR UPDATE"
            }
        };
        let expected: (i64, i64, i64, i64) = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(select)))
                .bind(&id)
                .bind(transfer.owner)
                .bind(transfer.provider)
                .fetch_one(connection)
                .await?
        });
        ensure!(expected.0 == transfer.started_at, "直连核对对象不匹配");
        let verified: Option<(i64, i64)> = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT bytes_up,bytes_down FROM flow_direct_provider_replay WHERE access_id=?",
            )))
            .bind(&id)
            .fetch_optional(connection)
            .await?
        });
        ensure!(
            verified.is_none_or(
                |(previous_up, previous_down)| up >= previous_up && down >= previous_down
            ),
            "提供端末次核对水位回退"
        );
        let insert = match self.backend {
            Backend::Mysql => {
                "INSERT IGNORE INTO flow_direct_provider_audit(access_id,provider_bytes_up,provider_bytes_down,compared) VALUES(?,?,?,0)"
            }
            _ => {
                "INSERT INTO flow_direct_provider_audit(access_id,provider_bytes_up,provider_bytes_down,compared) VALUES(?,?,?,0) ON CONFLICT(access_id) DO NOTHING"
            }
        };
        let inserted = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(insert)))
                .bind(&id)
                .bind(up)
                .bind(down)
                .execute(connection)
                .await?
                .rows_affected()
        });
        if inserted == 0 {
            let recorded: (i64, i64) = native_transaction!(tx, connection, {
                sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                    "SELECT provider_bytes_up,provider_bytes_down FROM flow_direct_provider_audit WHERE access_id=?",
                )))
                .bind(&id)
                .fetch_one(connection)
                .await?
            });
            ensure!(recorded == (up, down), "提供端末次核对样本不一致");
        }
        if expected.1 != 0 {
            self.reconcile_direct_provider(tx, transfer, (expected.2, expected.3))
                .await?;
        }
        Ok(())
    }

    pub(super) async fn reconcile_direct_provider(
        &self,
        tx: &mut NativeTransaction,
        transfer: &DirectTransfer<'_>,
        (up, down): (i64, i64),
    ) -> Result<()> {
        let id = transfer.access_id.to_string();
        let changed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE flow_direct_provider_audit SET compared=CASE WHEN provider_bytes_up=? AND provider_bytes_down=? THEN 1 ELSE 2 END WHERE access_id=? AND compared=0",
            )))
            .bind(up)
            .bind(down)
            .bind(&id)
            .execute(connection)
            .await?
            .rows_affected()
        });
        if changed != 0 {
            let result: i64 = native_transaction!(tx, connection, {
                sqlx::query_scalar(sqlx::AssertSqlSafe(
                    self.sql("SELECT compared FROM flow_direct_provider_audit WHERE access_id=?"),
                ))
                .bind(&id)
                .fetch_one(connection)
                .await?
            });
            self.record_direct_audit_history(tx, transfer, result == 1)
                .await?;
        }
        Ok(())
    }

    async fn record_direct_audit_history(
        &self,
        tx: &mut NativeTransaction,
        transfer: &DirectTransfer<'_>,
        matched: bool,
    ) -> Result<()> {
        let buckets = self
            .flow_retention(tx)
            .await?
            .retained(&super::flow_buckets(transfer.started_at)?);
        let suffix = match self.backend {
            Backend::Mysql => {
                " ON DUPLICATE KEY UPDATE matched=matched+VALUES(matched),mismatched=mismatched+VALUES(mismatched)"
            }
            _ => {
                " ON CONFLICT(period,owner,device,bucket) DO UPDATE SET matched=flow_direct_audit_history.matched+excluded.matched,mismatched=flow_direct_audit_history.mismatched+excluded.mismatched"
            }
        };
        native_transaction!(tx, connection, {
            let mut query = QueryBuilder::new(
                "INSERT INTO flow_direct_audit_history(period,owner,device,bucket,matched,mismatched) ",
            );
            query.push_values(
                buckets.iter().flat_map(|(period, bucket)| {
                    ["", transfer.provider].map(|device| (*period, *bucket, device))
                }),
                |mut row, (period, bucket, device)| {
                    row.push_bind(period)
                        .push_bind(transfer.owner)
                        .push_bind(device)
                        .push_bind(bucket)
                        .push_bind(i64::from(matched))
                        .push_bind(i64::from(!matched));
                },
            );
            query.push(suffix).build().execute(connection).await?;
        });
        Ok(())
    }
}
