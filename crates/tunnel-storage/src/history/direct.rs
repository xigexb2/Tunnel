//! 按认证直连的访问标识维护累计水位，和中继分别归集

use crate::{Backend, Database};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Datelike, TimeZone};
use chrono_tz::Asia::Shanghai;
use sqlx::{Any, Execute, FromRow, QueryBuilder, Transaction};
use uuid::Uuid;

mod audit;
mod provider_replay;
mod recovery;
pub(crate) use audit::SCHEMA as FLOW_DIRECT_PROVIDER_AUDIT_SCHEMA;
pub(crate) use provider_replay::SCHEMA as FLOW_DIRECT_PROVIDER_REPLAY_SCHEMA;
pub(crate) use recovery::SCHEMA as FLOW_DIRECT_REPORT_SCHEMA;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;

/// 统一中继和直连按上海时区划分的时间桶。
pub fn flow_buckets(at: i64) -> Result<[(&'static str, i64); 4]> {
    let local = DateTime::from_timestamp_millis(at)
        .context("采样时间超出范围")?
        .with_timezone(&Shanghai);
    let midnight = |day| {
        Shanghai
            .with_ymd_and_hms(local.year(), local.month(), day, 0, 0, 0)
            .single()
            .context("无法确定时间桶起点")
            .map(|time| time.timestamp_millis())
    };
    Ok([
        ("minute", at.div_euclid(MINUTE_MS) * MINUTE_MS),
        ("hour", at.div_euclid(HOUR_MS) * HOUR_MS),
        ("day", midnight(local.day())?),
        ("month", midnight(1)?),
    ])
}

pub struct DirectTransfer<'a> {
    pub access_id: Uuid,
    pub owner: &'a str,
    pub provider: &'a str,
    pub started_at: i64,
}

pub struct DirectReportGrant<'a> {
    pub visitor: &'a str,
    pub deadline_ms: i64,
    pub limit_ms: i64,
    pub provider_replay: bool,
}

#[derive(FromRow)]
struct Cursor {
    started_at: i64,
    bytes_up: i64,
    bytes_down: i64,
    finished: i64,
}

#[derive(Clone, Copy, Default)]
struct Delta {
    up: i64,
    down: i64,
    starts: i64,
}

impl Database {
    pub async fn open_direct_transfer(
        &self,
        transfer: &DirectTransfer<'_>,
        replay: Option<DirectReportGrant<'_>>,
    ) -> Result<()> {
        let mut tx = self.begin_traffic_write().await?;
        let statement = match self.backend {
            Backend::Mysql => {
                "INSERT IGNORE INTO flow_direct_transfers(access_id,owner,device,started_at,bytes_up,bytes_down,finished) VALUES(?,?,?,?,0,0,0)"
            }
            _ => {
                "INSERT INTO flow_direct_transfers(access_id,owner,device,started_at,bytes_up,bytes_down,finished) VALUES(?,?,?,?,0,0,0) ON CONFLICT(access_id) DO NOTHING"
            }
        };
        let inserted = sqlx::query(&self.sql(statement))
            .bind(transfer.access_id.to_string())
            .bind(transfer.owner)
            .bind(transfer.provider)
            .bind(transfer.started_at)
            .execute(&mut **tx)
            .await?;
        if inserted.rows_affected() == 0 {
            return Ok(());
        }
        if let Some(grant) = replay {
            sqlx::query(&self.sql(
                "INSERT INTO flow_direct_report_grants(access_id,visitor,deadline,session_limit) VALUES(?,?,?,?)",
            ))
            .bind(transfer.access_id.to_string())
            .bind(grant.visitor)
            .bind(grant.deadline_ms)
            .bind(grant.limit_ms)
            .execute(&mut **tx)
            .await?;
            if grant.provider_replay {
                self.open_provider_replay(
                    &mut tx,
                    transfer.access_id,
                    grant.deadline_ms,
                    grant.limit_ms,
                )
                .await?;
            }
        }
        self.add_direct(
            &mut tx,
            transfer,
            transfer.started_at,
            Delta {
                starts: 1,
                ..Delta::default()
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 同一次事务记录水位与各统计增量；任何样本最多归集一次。
    pub async fn record_direct_traffic(
        &self,
        transfer: &DirectTransfer<'_>,
        sampled_at: i64,
        up: i64,
        down: i64,
        final_sample: bool,
    ) -> Result<()> {
        let mut tx = self.begin_traffic_write().await?;
        self.record_direct_sample(&mut tx, transfer, (sampled_at, up, down, final_sample))
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_direct_sample(
        &self,
        tx: &mut Transaction<'_, Any>,
        transfer: &DirectTransfer<'_>,
        (sampled_at, up, down, final_sample): (i64, i64, i64, bool),
    ) -> Result<()> {
        let id = transfer.access_id.to_string();
        let select = match self.backend {
            Backend::Sqlite => {
                "SELECT started_at,bytes_up,bytes_down,finished FROM flow_direct_transfers WHERE access_id=? AND owner=? AND device=?"
            }
            _ => {
                "SELECT started_at,bytes_up,bytes_down,finished FROM flow_direct_transfers WHERE access_id=? AND owner=? AND device=? FOR UPDATE"
            }
        };
        let row: Cursor = sqlx::query_as(&self.sql(select))
            .bind(&id)
            .bind(transfer.owner)
            .bind(transfer.provider)
            .fetch_one(&mut **tx)
            .await?;
        ensure!(row.started_at == transfer.started_at, "直连流量会话不匹配");
        // 同一连接已收到更新累计值时，迟到的部分样本可直接确认。
        if !final_sample && up <= row.bytes_up && down <= row.bytes_down {
            return Ok(());
        }
        if row.finished != 0 {
            ensure!(
                final_sample && (up, down) == (row.bytes_up, row.bytes_down),
                "直连已按其他流量水位结算"
            );
            return Ok(());
        }
        ensure!(
            up >= row.bytes_up && down >= row.bytes_down,
            "直连上报累计值回退"
        );
        let changed = sqlx::query(&self.sql(
            "UPDATE flow_direct_transfers SET bytes_up=?,bytes_down=?,finished=? WHERE access_id=? AND owner=? AND device=? AND bytes_up=? AND bytes_down=? AND finished=0",
        ))
        .bind(up)
        .bind(down)
        .bind(i64::from(final_sample))
        .bind(&id)
        .bind(transfer.owner)
        .bind(transfer.provider)
        .bind(row.bytes_up)
        .bind(row.bytes_down)
        .execute(&mut **tx)
        .await?;
        ensure!(changed.rows_affected() == 1, "直连流量上报存在并发写入");
        let delta = Delta {
            up: up - row.bytes_up,
            down: down - row.bytes_down,
            ..Delta::default()
        };
        if delta.up != 0 || delta.down != 0 {
            self.add_direct(tx, transfer, sampled_at, delta).await?;
        }
        if final_sample {
            self.finish_direct(tx, transfer).await?;
            self.reconcile_direct_provider(tx, transfer, (up, down))
                .await?;
        }
        Ok(())
    }

    async fn add_direct(
        &self,
        tx: &mut Transaction<'_, Any>,
        transfer: &DirectTransfer<'_>,
        at: i64,
        delta: Delta,
    ) -> Result<()> {
        let buckets = self.flow_retention(tx).await?.retained(&flow_buckets(at)?);
        let mut statement = QueryBuilder::<Any>::new(
            "INSERT INTO flow_direct_history(period,owner,device,bucket,bytes_up,bytes_down,starts,finishes) ",
        );
        statement.push_values(
            buckets.into_iter().flat_map(|(period, bucket)| {
                ["", transfer.provider].map(|device| (period, bucket, device))
            }),
            |mut value, (period, bucket, device)| {
                value
                    .push_bind(period)
                    .push_bind(transfer.owner)
                    .push_bind(device)
                    .push_bind(bucket);
                value
                    .push_bind(delta.up)
                    .push_bind(delta.down)
                    .push_bind(delta.starts)
                    .push_bind(0_i64);
            },
        );
        // 先截断本次增量再相加，避免多个不可信客户端长期重复上报造成聚合溢出。
        let suffix = match self.backend {
            Backend::Mysql => {
                " ON DUPLICATE KEY UPDATE bytes_up=bytes_up+LEAST(9223372036854775807-bytes_up,VALUES(bytes_up)),bytes_down=bytes_down+LEAST(9223372036854775807-bytes_down,VALUES(bytes_down)),starts=starts+VALUES(starts)"
            }
            Backend::Postgres => {
                " ON CONFLICT(period,owner,device,bucket) DO UPDATE SET bytes_up=flow_direct_history.bytes_up+LEAST(9223372036854775807-flow_direct_history.bytes_up,excluded.bytes_up),bytes_down=flow_direct_history.bytes_down+LEAST(9223372036854775807-flow_direct_history.bytes_down,excluded.bytes_down),starts=flow_direct_history.starts+excluded.starts"
            }
            Backend::Sqlite => {
                " ON CONFLICT(period,owner,device,bucket) DO UPDATE SET bytes_up=flow_direct_history.bytes_up+MIN(9223372036854775807-flow_direct_history.bytes_up,excluded.bytes_up),bytes_down=flow_direct_history.bytes_down+MIN(9223372036854775807-flow_direct_history.bytes_down,excluded.bytes_down),starts=flow_direct_history.starts+excluded.starts"
            }
        };
        statement.push(suffix);
        execute(&mut statement, self, &mut **tx).await?;
        Ok(())
    }

    async fn finish_direct(
        &self,
        tx: &mut Transaction<'_, Any>,
        transfer: &DirectTransfer<'_>,
    ) -> Result<()> {
        // 结算只更新已有起始桶，避免重建已清理的历史。
        let mut statement = QueryBuilder::<Any>::new(
            "UPDATE flow_direct_history SET finishes=finishes+1 WHERE owner=",
        );
        statement
            .push_bind(transfer.owner)
            .push(" AND (device='' OR device=")
            .push_bind(transfer.provider)
            .push(") AND (");
        for (index, (period, bucket)) in flow_buckets(transfer.started_at)?.into_iter().enumerate()
        {
            if index != 0 {
                statement.push(" OR ");
            }
            statement
                .push("(period=")
                .push_bind(period)
                .push(" AND bucket=")
                .push_bind(bucket)
                .push(")");
        }
        statement.push(")");
        execute(&mut statement, self, &mut **tx).await?;
        Ok(())
    }

    pub(super) async fn clean_direct_transfers(&self, cutoff: i64) -> Result<u64> {
        let keys: Vec<String> = sqlx::query_scalar(&self.sql(
            "SELECT access_id FROM flow_direct_transfers WHERE started_at<? ORDER BY started_at,access_id LIMIT 500",
        ))
        .bind(cutoff)
        .fetch_all(self.read_pool())
        .await?;
        if keys.is_empty() {
            return Ok(0);
        }
        let mut statement =
            QueryBuilder::<Any>::new("DELETE FROM flow_direct_transfers WHERE access_id IN (");
        let mut ids = statement.separated(",");
        for id in &keys {
            ids.push_bind(id);
        }
        ids.push_unseparated(")");
        execute(&mut statement, self, &mut *self.traffic_connection().await?).await
    }
}

async fn execute<'e>(
    statement: &mut QueryBuilder<'_, Any>,
    db: &Database,
    executor: impl sqlx::Executor<'e, Database = Any>,
) -> Result<u64> {
    let adapted = db.adapt_sql(statement.sql()).into_owned();
    let args = statement
        .build()
        .take_arguments()
        .map_err(sqlx::Error::Encode)?
        .context("缺少直连流量写入参数")?;
    Ok(sqlx::query_with(&adapted, args)
        .execute(executor)
        .await?
        .rows_affected())
}
