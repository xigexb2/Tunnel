//! 在清理细粒度流量前持久化水位，延迟重放只进入尚保留的时间桶。

use crate::{Backend, Database};
use anyhow::{Context, Result};
use sqlx::{Any, Execute, FromRow, QueryBuilder, Transaction};

const DAY_MS: i64 = 86_400_000;
const RETENTION_BATCH: i64 = 500;

#[derive(Default)]
pub struct Cleanup {
    pub removed: u64,
    pub pending: bool,
}

impl Cleanup {
    fn add(&mut self, removed: u64) {
        self.removed += removed;
        self.pending |= removed >= RETENTION_BATCH as u64;
    }
}

#[derive(Default, FromRow)]
pub(super) struct Cutoffs {
    minute_before: i64,
    hour_before: i64,
    day_before: i64,
}

impl Cutoffs {
    pub(super) fn query(backend: Backend) -> &'static str {
        match backend {
            Backend::Postgres | Backend::Mysql => {
                "SELECT minute_before,hour_before,day_before FROM flow_retention WHERE slot=1 FOR SHARE"
            }
            Backend::Sqlite => {
                "SELECT minute_before,hour_before,day_before FROM flow_retention WHERE slot=1"
            }
        }
    }

    fn periods(&self) -> [(&'static str, i64); 3] {
        [
            ("minute", self.minute_before),
            ("hour", self.hour_before),
            ("day", self.day_before),
        ]
    }

    pub(super) fn retained(&self, buckets: &[(&'static str, i64)]) -> Vec<(&'static str, i64)> {
        buckets
            .iter()
            .copied()
            .filter(|(period, bucket)| {
                self.periods()
                    .into_iter()
                    .all(|(name, cutoff)| name != *period || *bucket >= cutoff)
            })
            .collect()
    }
}

impl Database {
    pub(super) async fn flow_retention(&self, tx: &mut Transaction<'_, Any>) -> Result<Cutoffs> {
        Ok(sqlx::query_as(Cutoffs::query(self.backend))
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or_default())
    }

    pub async fn initialize_flow_retention(&self) -> Result<()> {
        let sql = match self.backend {
            Backend::Mysql => {
                "INSERT IGNORE INTO flow_retention(slot,minute_before,hour_before,day_before,pending) VALUES(1,0,0,0,0)"
            }
            _ => {
                "INSERT INTO flow_retention(slot,minute_before,hour_before,day_before,pending) VALUES(1,0,0,0,0) ON CONFLICT(slot) DO NOTHING"
            }
        };
        sqlx::query(sql)
            .execute(&mut *self.traffic_connection().await?)
            .await?;
        Ok(())
    }

    pub async fn history_cleanup_pending(&self) -> Result<bool> {
        let pending: i64 = sqlx::query_scalar("SELECT pending FROM flow_retention WHERE slot=1")
            .fetch_one(self.read_pool())
            .await?;
        Ok(pending != 0)
    }

    async fn advance_retention(&self, now: i64) -> Result<Cutoffs> {
        let mut tx = self.begin_traffic_write().await?;
        let maximum = match self.backend {
            Backend::Sqlite => "MAX",
            Backend::Postgres | Backend::Mysql => "GREATEST",
        };
        let sql = format!(
            "UPDATE flow_retention SET minute_before={maximum}(minute_before,?),hour_before={maximum}(hour_before,?),day_before={maximum}(day_before,?),pending=1 WHERE slot=1"
        );
        let sql = self.adapt_sql(&sql);
        sqlx::query(&sql)
            .bind(now.saturating_sub(7 * DAY_MS))
            .bind(now.saturating_sub(90 * DAY_MS))
            .bind(now.saturating_sub(730 * DAY_MS))
            .execute(&mut **tx)
            .await?;
        let cutoffs = self.flow_retention(&mut tx).await?;
        tx.commit().await?;
        Ok(cutoffs)
    }

    pub async fn clean_history(&self, now: i64) -> Result<Cleanup> {
        let cutoffs = self.advance_retention(now).await?;
        self.clean_history_page(&cutoffs).await
    }

    pub async fn continue_history_cleanup(&self) -> Result<Cleanup> {
        let cutoffs = sqlx::query_as(
            "SELECT minute_before,hour_before,day_before FROM flow_retention WHERE slot=1",
        )
        .fetch_one(self.read_pool())
        .await?;
        self.clean_history_page(&cutoffs).await
    }

    async fn clean_history_page(&self, cutoffs: &Cutoffs) -> Result<Cleanup> {
        let mut result = Cleanup::default();
        // 月桶与细桶在同一事务写入。水位推进后，晚到样本仍可补入粗粒度报表。
        for (period, cutoff) in cutoffs.periods() {
            for table in [
                "flow_history",
                "flow_direct_history",
                "flow_direct_audit_history",
                "flow_attributed_history",
            ] {
                result.add(self.clean_flow_buckets(table, period, cutoff).await?);
            }
        }
        result.add(self.clean_direct_transfers(cutoffs.minute_before).await?);
        let (audit, runs) = self.clean_operations(cutoffs.hour_before).await?;
        result.add(audit);
        result.add(runs);
        // 可回收有独立摘要的旧索引项。摘要和没有摘要的旧 ID 继续阻止历史重放重复累计。
        result.add(self.clean_batch_index(cutoffs.minute_before).await?);
        if !result.pending {
            sqlx::query("UPDATE flow_retention SET pending=0 WHERE slot=1")
                .execute(&mut *self.traffic_connection().await?)
                .await?;
        }
        Ok(result)
    }

    async fn clean_flow_buckets(&self, table: &str, period: &str, cutoff: i64) -> Result<u64> {
        let attributed = table == "flow_attributed_history";
        let dimensions = if attributed {
            "dimension,resource"
        } else {
            "'',device"
        };
        let order = if attributed {
            "dimension,resource"
        } else {
            "device"
        };
        let sql = format!(
            "SELECT owner,{dimensions},bucket FROM {table} WHERE period=? AND bucket<? ORDER BY bucket,owner,{order} LIMIT ?"
        );
        let sql = self.adapt_sql(&sql);
        let keys: Vec<(String, String, String, i64)> = sqlx::query_as(&sql)
            .bind(period)
            .bind(cutoff)
            .bind(RETENTION_BATCH)
            .fetch_all(self.read_pool())
            .await?;
        let mut count = 0;
        for chunk in keys.chunks(100) {
            let mut query = QueryBuilder::<Any>::new(format!("DELETE FROM {table} WHERE period="));
            query.push_bind(period).push(" AND (");
            let mut terms = query.separated(" OR ");
            for (owner, dimension, resource, bucket) in chunk {
                terms
                    .push("(owner=")
                    .push_bind_unseparated(owner)
                    .push_unseparated(" AND bucket=")
                    .push_bind_unseparated(*bucket);
                if attributed {
                    terms
                        .push_unseparated(" AND dimension=")
                        .push_bind_unseparated(dimension)
                        .push_unseparated(" AND resource=");
                } else {
                    terms.push_unseparated(" AND device=");
                }
                terms.push_bind_unseparated(resource).push_unseparated(")");
            }
            terms.push_unseparated(")");
            count += self.execute_history_delete(&mut query).await?;
        }
        Ok(count)
    }

    async fn clean_operations(&self, cutoff: i64) -> Result<(u64, u64)> {
        let audit_keys: Vec<(i64, String)> = sqlx::query_as(
            &self.sql("SELECT happened_at,id FROM operation_audit WHERE happened_at<? ORDER BY happened_at,id LIMIT ?"),
        )
        .bind(cutoff)
        .bind(RETENTION_BATCH)
        .fetch_all(self.read_pool())
        .await?;
        let mut audit = 0;
        for chunk in audit_keys.chunks(100) {
            let mut query = QueryBuilder::<Any>::new("DELETE FROM operation_audit WHERE ");
            let mut terms = query.separated(" OR ");
            for (at, id) in chunk {
                terms
                    .push("(happened_at=")
                    .push_bind_unseparated(*at)
                    .push_unseparated(" AND id=")
                    .push_bind_unseparated(id)
                    .push_unseparated(")");
            }
            audit += self.execute_history_delete(&mut query).await?;
        }
        let runs = self.clean_ids(
            "operation_job_runs",
            "SELECT id FROM operation_job_runs WHERE started_at<? AND status<>'running' ORDER BY started_at,id LIMIT ?",
            cutoff,
        ).await?;
        Ok((audit, runs))
    }

    async fn clean_batch_index(&self, cutoff: i64) -> Result<u64> {
        self.clean_ids(
            "flow_batches",
            "SELECT b.id FROM flow_batches b INNER JOIN flow_batch_digests d ON d.id=b.id WHERE b.sampled_at<? ORDER BY b.sampled_at,b.id LIMIT ?",
            cutoff,
        ).await
    }

    async fn clean_ids(&self, table: &str, sql: &'static str, cutoff: i64) -> Result<u64> {
        let ids: Vec<String> = sqlx::query_scalar(&self.sql(sql))
            .bind(cutoff)
            .bind(RETENTION_BATCH)
            .fetch_all(self.read_pool())
            .await?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut query = QueryBuilder::<Any>::new(format!("DELETE FROM {table} WHERE id IN ("));
        let mut list = query.separated(",");
        for id in ids {
            list.push_bind(id);
        }
        list.push_unseparated(")");
        self.execute_history_delete(&mut query).await
    }

    async fn execute_history_delete(&self, query: &mut QueryBuilder<'_, Any>) -> Result<u64> {
        let adapted = self.adapt_sql(query.sql()).into_owned();
        let arguments = query
            .build()
            .take_arguments()
            .map_err(sqlx::Error::Encode)?
            .context("缺少历史清理参数")?;
        Ok(sqlx::query_with(&adapted, arguments)
            .execute(&mut *self.traffic_connection().await?)
            .await?
            .rows_affected())
    }
}
