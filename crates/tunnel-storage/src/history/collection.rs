//! 中继流量的批次去重、日志水位和时间桶更新。

use super::{FlowBatch, native_traffic_transaction, retention::Cutoffs};
use crate::{Backend, Database};
use anyhow::{Result, ensure};
use sqlx::{Encode, QueryBuilder, Type};
use uuid::Uuid;

const CLAIM_DIGEST: &str =
    "INSERT INTO flow_batch_digests(id,digest,journal_source,sampled_at) VALUES(?,?,?,?)";
const CLAIM_BATCH: &str = "INSERT INTO flow_batches(id,sampled_at) VALUES(?,?)";
const CHECK_JOURNAL: &str = "SELECT last_batch FROM flow_journal_sources WHERE id=?";
const ADVANCE_JOURNAL: &str =
    "UPDATE flow_journal_sources SET last_batch=? WHERE id=? AND last_batch<>?";

impl Database {
    pub async fn save_flow_batch(&self, batch: &FlowBatch) -> Result<()> {
        self.save_collected_flow(batch, None).await
    }

    pub async fn save_journaled_flow(&self, source: Uuid, batch: &FlowBatch) -> Result<()> {
        self.save_collected_flow(batch, Some(source)).await
    }

    async fn save_collected_flow(&self, batch: &FlowBatch, source: Option<Uuid>) -> Result<()> {
        if batch.data.is_empty() && batch.attributed.is_empty() {
            return Ok(());
        }
        ensure!(
            batch
                .data
                .iter()
                .map(|row| row.2)
                .chain(batch.attributed.iter().map(|row| row.3))
                .all(|sample| [
                    sample.up,
                    sample.down,
                    sample.datagrams_up,
                    sample.datagrams_down
                ]
                .into_iter()
                .all(|value| value >= 0)),
            "流量批次包含负计数"
        );
        let id = batch.id.to_string();
        let source = source.map(|source| source.to_string());
        let payload =
            serde_json::to_vec(&(batch.at, &batch.buckets, &batch.data, &batch.attributed))?;
        let digest = tunnel_pki::fingerprint(&payload);
        let digest_claim = self
            .adapt_sql(&claim_sql(self.backend, CLAIM_DIGEST))
            .into_owned();
        let batch_claim = self
            .adapt_sql(&claim_sql(self.backend, CLAIM_BATCH))
            .into_owned();
        let digest_query = self.sql("SELECT digest FROM flow_batch_digests WHERE id=?");
        let journal_query = self.sql(CHECK_JOURNAL);
        let journal_update = self.sql(ADVANCE_JOURNAL);
        let cutoff_query = Cutoffs::query(self.backend);
        native_traffic_transaction!(self, tx, Driver, {
            let claimed = sqlx::query(sqlx::AssertSqlSafe(&*digest_claim))
                .bind(&id)
                .bind(&digest)
                .bind(source.as_deref().unwrap_or_default())
                .bind(batch.at)
                .execute(&mut **tx)
                .await?;
            if claimed.rows_affected() == 0 {
                // 摘要与水位是 ASCII 文本。按字节解码，兼容 MySQL 的二进制排序规则。
                let row = sqlx::query(sqlx::AssertSqlSafe(&*digest_query))
                    .bind(&id)
                    .fetch_one(&mut **tx)
                    .await?;
                let stored: String = sqlx::Row::try_get_unchecked(&row, 0)?;
                ensure!(stored == digest, "流量批次编号重复且内容不同");
                return Ok(());
            }
            let claimed = sqlx::query(sqlx::AssertSqlSafe(&*batch_claim))
                .bind(&id)
                .bind(batch.at)
                .execute(&mut **tx)
                .await?;
            if claimed.rows_affected() == 0 {
                return Ok(());
            }
            // 兼容旧日志的最后一个确认批次，摘要、时间桶和水位同事务提交。
            if let Some(source) = &source {
                let updated = sqlx::query(sqlx::AssertSqlSafe(&*journal_update))
                    .bind(&id)
                    .bind(source)
                    .bind(&id)
                    .execute(&mut **tx)
                    .await?;
                if updated.rows_affected() == 0 {
                    let row = sqlx::query(sqlx::AssertSqlSafe(&*journal_query))
                        .bind(source)
                        .fetch_one(&mut **tx)
                        .await?;
                    let last: String = sqlx::Row::try_get_unchecked(&row, 0)?;
                    ensure!(last == id, "统计日志确认水位与批次不一致");
                    return Ok(());
                }
            }
            let cutoffs: Cutoffs = sqlx::query_as(cutoff_query)
                .fetch_optional(&mut **tx)
                .await?
                .unwrap_or_default();
            let buckets = cutoffs.retained(&batch.buckets);
            if buckets.is_empty() {
                return Ok(());
            }
            let suffix =
                add_flow_suffix(self.backend, "flow_history", "period,owner,device,bucket");
            for chunk in batch.data.chunks(30) {
                history_rows::<Driver>(chunk, &buckets, &suffix)
                    .build()
                    .execute(&mut **tx)
                    .await?;
            }
            let suffix = add_flow_suffix(
                self.backend,
                "flow_attributed_history",
                "period,dimension,bucket,owner,resource",
            );
            for chunk in batch.attributed.chunks(25) {
                attributed_rows::<Driver>(chunk, &buckets, &suffix)
                    .build()
                    .execute(&mut **tx)
                    .await?;
            }
            Ok(())
        })
    }
}

fn claim_sql(backend: Backend, insert: &str) -> String {
    match backend {
        Backend::Mysql => insert.replacen("INSERT INTO", "INSERT IGNORE INTO", 1),
        _ => format!("{insert} ON CONFLICT(id) DO NOTHING"),
    }
}

fn history_rows<'a, DB: sqlx::Database>(
    rows: &'a [super::TrafficSample],
    buckets: &[(&'static str, i64)],
    conflict: &str,
) -> QueryBuilder<DB>
where
    &'a str: Encode<'a, DB> + Type<DB>,
    i64: Encode<'a, DB> + Type<DB>,
{
    let mut query = QueryBuilder::new(
        "INSERT INTO flow_history(period,owner,device,bucket,bytes_up,bytes_down,datagrams_up,datagrams_down) ",
    );
    // 一个批次最多 30 行乘四个时间桶和八列，兼容旧 SQLite 的绑定上限。
    query.push_values(
        rows.iter()
            .flat_map(|row| buckets.iter().map(move |bucket| (row, bucket))),
        |mut list, ((owner, device, sample), (period, bucket))| {
            list.push_bind(*period)
                .push_bind(owner.as_str())
                .push_bind(device.as_str())
                .push_bind(*bucket)
                .push_bind(sample.up)
                .push_bind(sample.down)
                .push_bind(sample.datagrams_up)
                .push_bind(sample.datagrams_down);
        },
    );
    query.push(conflict);
    query
}

fn attributed_rows<'a, DB: sqlx::Database>(
    rows: &'a [super::AttributedSample],
    buckets: &[(&'static str, i64)],
    conflict: &str,
) -> QueryBuilder<DB>
where
    &'a str: Encode<'a, DB> + Type<DB>,
    i64: Encode<'a, DB> + Type<DB>,
{
    let mut query = QueryBuilder::new(
        "INSERT INTO flow_attributed_history(period,dimension,bucket,owner,resource,bytes_up,bytes_down,datagrams_up,datagrams_down) ",
    );
    query.push_values(
        buckets
            .iter()
            .flat_map(|bucket| rows.iter().map(move |row| (row, bucket))),
        |mut list, ((owner, dimension, resource, sample), (period, bucket))| {
            list.push_bind(*period)
                .push_bind(dimension.as_str())
                .push_bind(*bucket)
                .push_bind(owner.as_str())
                .push_bind(resource.as_str())
                .push_bind(sample.up)
                .push_bind(sample.down)
                .push_bind(sample.datagrams_up)
                .push_bind(sample.datagrams_down);
        },
    );
    query.push(conflict);
    query
}

fn add_flow_suffix(backend: Backend, table: &str, columns: &str) -> String {
    let fields = ["bytes_up", "bytes_down", "datagrams_up", "datagrams_down"];
    let prefix = match backend {
        Backend::Mysql => " ON DUPLICATE KEY UPDATE ".to_owned(),
        _ => format!(" ON CONFLICT({columns}) DO UPDATE SET "),
    };
    let additions = fields.map(|field| {
        let (current, added, least) = match backend {
            Backend::Mysql => (field.to_owned(), format!("VALUES({field})"), "LEAST"),
            Backend::Postgres => (
                format!("{table}.{field}"),
                format!("excluded.{field}"),
                "LEAST",
            ),
            Backend::Sqlite => (
                format!("{table}.{field}"),
                format!("excluded.{field}"),
                "MIN",
            ),
        };
        format!("{field}={current}+{least}(9223372036854775807-{current},{added})")
    });
    prefix + &additions.join(",")
}
