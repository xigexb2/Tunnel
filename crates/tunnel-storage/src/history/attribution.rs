//! 凭据、映射与网关节点的历史计量，以及流量批次内容校验。

use super::{FlowBatch, Sample};
use crate::{Backend, Database};
use anyhow::{Context, Result, ensure};
use sqlx::{Any, Execute, QueryBuilder, Transaction};
use uuid::Uuid;

pub(crate) const FLOW_ATTRIBUTION_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS flow_attributed_history (
    period VARCHAR(8) NOT NULL, owner VARCHAR(40) NOT NULL, dimension VARCHAR(12) NOT NULL,
    resource VARCHAR(128) NOT NULL, bucket BIGINT NOT NULL,
    bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    datagrams_up BIGINT NOT NULL, datagrams_down BIGINT NOT NULL,
    PRIMARY KEY(period,dimension,bucket,owner,resource)
);
CREATE TABLE IF NOT EXISTS flow_batch_digests (
    id VARCHAR(36) PRIMARY KEY, digest VARCHAR(64) NOT NULL,
    journal_source VARCHAR(36) NOT NULL, sampled_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS flow_retention (
    slot BIGINT PRIMARY KEY, minute_before BIGINT NOT NULL,
    hour_before BIGINT NOT NULL, day_before BIGINT NOT NULL, pending BIGINT NOT NULL
);
CREATE INDEX flow_history_time ON flow_history(period,bucket,owner,device);
CREATE INDEX flow_direct_history_time ON flow_direct_history(period,bucket,owner,device);
CREATE INDEX flow_attributed_history_time ON flow_attributed_history(period,bucket,owner,dimension,resource);
CREATE INDEX flow_batches_sampled ON flow_batches(sampled_at,id);
"#;

pub type AttributedSample = (String, String, String, Sample);

impl Database {
    pub(super) async fn claim_flow_digest(
        &self,
        tx: &mut Transaction<'_, Any>,
        batch: &FlowBatch,
        source: Option<Uuid>,
    ) -> Result<bool> {
        let payload =
            serde_json::to_vec(&(batch.at, &batch.buckets, &batch.data, &batch.attributed))?;
        let digest = tunnel_pki::fingerprint(&payload);
        let id = batch.id.to_string();
        let statement = match self.backend {
            Backend::Mysql => {
                "INSERT IGNORE INTO flow_batch_digests(id,digest,journal_source,sampled_at) VALUES(?,?,?,?)"
            }
            _ => {
                "INSERT INTO flow_batch_digests(id,digest,journal_source,sampled_at) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING"
            }
        };
        let changed = sqlx::query(&self.sql(statement))
            .bind(&id)
            .bind(&digest)
            .bind(source.map_or_else(String::new, |source| source.to_string()))
            .bind(batch.at)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        if changed == 1 {
            return Ok(true);
        }
        let stored: String =
            sqlx::query_scalar(&self.sql("SELECT digest FROM flow_batch_digests WHERE id=?"))
                .bind(id)
                .fetch_one(&mut **tx)
                .await?;
        ensure!(stored == digest, "流量批次编号重复且内容不同");
        Ok(false)
    }

    pub(super) async fn save_attributed_flow(
        &self,
        tx: &mut Transaction<'_, Any>,
        batch: &FlowBatch,
        buckets: &[(&'static str, i64)],
    ) -> Result<()> {
        if buckets.is_empty() {
            return Ok(());
        }
        let suffix = self.add_flow_suffix(
            "flow_attributed_history",
            "period,dimension,bucket,owner,resource",
        );
        // 九列乘四个时间桶，保持在 SQLite 的保守绑定上限以内。
        for chunk in batch.attributed.chunks(25) {
            let mut query = QueryBuilder::<Any>::new(
                "INSERT INTO flow_attributed_history(period,dimension,bucket,owner,resource,bytes_up,bytes_down,datagrams_up,datagrams_down) ",
            );
            query.push_values(
                buckets
                    .iter()
                    .flat_map(|bucket| chunk.iter().map(move |row| (row, bucket))),
                |mut values, ((owner, dimension, resource, sample), (period, bucket))| {
                    values
                        .push_bind(*period)
                        .push_bind(dimension)
                        .push_bind(*bucket)
                        .push_bind(owner)
                        .push_bind(resource)
                        .push_bind(sample.up)
                        .push_bind(sample.down)
                        .push_bind(sample.datagrams_up)
                        .push_bind(sample.datagrams_down);
                },
            );
            query.push(&suffix);
            let adapted = self.adapt_sql(query.sql()).into_owned();
            let arguments = query
                .build()
                .take_arguments()
                .map_err(sqlx::Error::Encode)?
                .context("缺少流量归因写入参数")?;
            sqlx::query_with(&adapted, arguments)
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }

    pub(super) fn add_flow_suffix(&self, table: &str, columns: &str) -> String {
        let fields = ["bytes_up", "bytes_down", "datagrams_up", "datagrams_down"];
        let prefix = if matches!(self.backend, Backend::Mysql) {
            " ON DUPLICATE KEY UPDATE ".to_owned()
        } else {
            format!(" ON CONFLICT({columns}) DO UPDATE SET ")
        };
        let additions = fields.map(|field| {
            let (current, added, least) = match self.backend {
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
}
