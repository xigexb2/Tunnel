//! 在清理细粒度流量前持久化水位，延迟重放只进入尚保留的时间桶。

use super::native_traffic_transaction;
use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::Result;
use sqlx::{FromRow, QueryBuilder, Row};

const DAY_MS: i64 = 86_400_000;
const RETENTION_BATCH: i64 = 500;

/// 当前清理批次的删除量和后续清理提示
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

/// 各时间桶粒度的持久保留水位，时间单位为 Unix 毫秒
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

    /// 按当前水位过滤写入时间桶，禁止重放产生已过保存期的细粒度数据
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
    pub(super) async fn flow_retention(&self, tx: &mut NativeTransaction) -> Result<Cutoffs> {
        let query = Cutoffs::query(self.backend);
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(query).fetch_optional(connection).await?
        })
        .unwrap_or_default())
    }

    /// 在缺少记录时创建单行流量保留水位
    pub async fn initialize_flow_retention(&self) -> Result<()> {
        let sql = match self.backend {
            Backend::Mysql => {
                "INSERT IGNORE INTO flow_retention(slot,minute_before,hour_before,day_before,pending) VALUES(1,0,0,0,0)"
            }
            _ => {
                "INSERT INTO flow_retention(slot,minute_before,hour_before,day_before,pending) VALUES(1,0,0,0,0) ON CONFLICT(slot) DO NOTHING"
            }
        };
        native_write!(self, Lane::Traffic, connection, {
            sqlx::query(sql).execute(connection).await?;
            Ok(())
        })
    }

    /// 检查是否仍有上次未清理完的历史条目
    pub async fn history_cleanup_pending(&self) -> Result<bool> {
        let pending: i64 = native_read!(self, pool, {
            sqlx::query_scalar("SELECT pending FROM flow_retention WHERE slot=1")
                .fetch_one(pool)
                .await?
        });
        Ok(pending != 0)
    }

    async fn advance_retention(&self, now: i64) -> Result<Cutoffs> {
        let maximum = match self.backend {
            Backend::Sqlite => "MAX",
            Backend::Postgres | Backend::Mysql => "GREATEST",
        };
        let sql = format!(
            "UPDATE flow_retention SET minute_before={maximum}(minute_before,?),hour_before={maximum}(hour_before,?),day_before={maximum}(day_before,?),pending=1 WHERE slot=1"
        );
        let sql = self.adapt_sql(&sql);
        native_traffic_transaction!(self, tx, _Driver, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(now.saturating_sub(7 * DAY_MS))
                .bind(now.saturating_sub(90 * DAY_MS))
                .bind(now.saturating_sub(730 * DAY_MS))
                .execute(&mut **tx)
                .await?;
            Ok(sqlx::query_as(Cutoffs::query(self.backend))
                .fetch_one(&mut **tx)
                .await?)
        })
    }

    /// 先持久推进保留水位，再分批处理过期历史
    pub async fn clean_history(&self, now: i64) -> Result<Cleanup> {
        let cutoffs = self.advance_retention(now).await?;
        self.clean_history_page(&cutoffs).await
    }

    /// 按照已持久水位继续清理，无需重新计算保留边界
    pub async fn continue_history_cleanup(&self) -> Result<Cleanup> {
        let cutoffs = native_read!(self, pool, {
            sqlx::query_as(
                "SELECT minute_before,hour_before,day_before FROM flow_retention WHERE slot=1",
            )
            .fetch_one(pool)
            .await?
        });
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
        // 活动日志使用独立的可配置保留天数，默认保留最近 30 天。
        let retention_days = self.activity_retention_days().await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let before = now.saturating_sub(i64::from(retention_days) * DAY_MS);
        result.add(self.clean_activity(before).await?);
        if !result.pending {
            native_write!(self, Lane::Traffic, connection, {
                sqlx::query("UPDATE flow_retention SET pending=0 WHERE slot=1")
                    .execute(connection)
                    .await?;
                Ok(())
            })?;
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
        let keys: Vec<(String, String, String, i64)> = native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(period)
                .bind(cutoff)
                .bind(RETENTION_BATCH)
                .fetch_all(pool)
                .await?;
            rows.iter()
                .map(|row| {
                    Ok((
                        // MySQL 的二进制排序规则不改变逻辑字段的 UTF-8 编码。
                        row.try_get_unchecked(0)?,
                        row.try_get_unchecked(1)?,
                        row.try_get_unchecked(2)?,
                        row.try_get(3)?,
                    ))
                })
                .collect::<sqlx::Result<_>>()?
        });
        let mut count = 0;
        for chunk in keys.chunks(100) {
            count += native_write!(self, Lane::Traffic, connection, {
                let mut query = QueryBuilder::new(format!("DELETE FROM {table} WHERE period="));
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
                Ok(query.build().execute(connection).await?.rows_affected())
            })?;
        }
        Ok(count)
    }

    async fn clean_operations(&self, cutoff: i64) -> Result<(u64, u64)> {
        let sql = self.sql("SELECT happened_at,id FROM operation_audit WHERE happened_at<? ORDER BY happened_at,id LIMIT ?");
        let audit_keys: Vec<(i64, String)> = native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(cutoff)
                .bind(RETENTION_BATCH)
                .fetch_all(pool)
                .await?;
            rows.iter()
                .map(|row| Ok((row.try_get(0)?, row.try_get_unchecked(1)?)))
                .collect::<sqlx::Result<_>>()?
        });
        let mut audit = 0;
        for chunk in audit_keys.chunks(100) {
            audit += native_write!(self, Lane::Traffic, connection, {
                let mut query = QueryBuilder::new("DELETE FROM operation_audit WHERE ");
                let mut terms = query.separated(" OR ");
                for (at, id) in chunk {
                    terms
                        .push("(happened_at=")
                        .push_bind_unseparated(*at)
                        .push_unseparated(" AND id=")
                        .push_bind_unseparated(id)
                        .push_unseparated(")");
                }
                Ok(query.build().execute(connection).await?.rows_affected())
            })?;
        }
        let runs = self.clean_ids(
            "DELETE FROM operation_job_runs WHERE id IN (",
            "SELECT id FROM operation_job_runs WHERE started_at<? AND status<>'running' ORDER BY started_at,id LIMIT ?",
            cutoff,
        ).await?;
        Ok((audit, runs))
    }

    pub(super) async fn clean_ids(
        &self,
        delete: &'static str,
        select: &'static str,
        cutoff: i64,
    ) -> Result<u64> {
        let select = self.sql(select);
        let ids: Vec<String> = native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*select))
                .bind(cutoff)
                .bind(RETENTION_BATCH)
                .fetch_all(pool)
                .await?;
            rows.iter()
                .map(|row| row.try_get_unchecked(0))
                .collect::<sqlx::Result<_>>()?
        });
        if ids.is_empty() {
            return Ok(0);
        }
        native_write!(self, Lane::Traffic, connection, {
            let mut query = QueryBuilder::new(delete);
            let mut list = query.separated(",");
            for id in &ids {
                list.push_bind(id);
            }
            list.push_unseparated(")");
            Ok(query.build().execute(connection).await?.rows_affected())
        })
    }
}
