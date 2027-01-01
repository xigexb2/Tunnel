//! 运行审计的原生批量写入和历史分页。

use super::{AuditRow, native_traffic_transaction};
use crate::{Backend, Database, repository::NativePool};
use anyhow::Result;
use sqlx::{Encode, QueryBuilder, Row, Type};

const DEVICE_OWNER: &str = "SELECT owner FROM client_owners WHERE client_id=?";
const AUDIT_COLUMNS: &str =
    "happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version";

impl Database {
    pub async fn device_owner(&self, device: &str) -> Result<Option<String>> {
        let statement = self.sql(DEVICE_OWNER);
        let owner = match self.repository.read() {
            NativePool::Sqlite(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(&*statement))
                    .bind(device)
                    .fetch_optional(pool)
                    .await?
            }
            NativePool::Postgres(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(&*statement))
                    .bind(device)
                    .fetch_optional(pool)
                    .await?
            }
            NativePool::Mysql(pool) => sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(device)
                .fetch_optional(pool)
                .await?
                .map(|row| row.try_get_unchecked(0))
                .transpose()?,
        };
        Ok(owner)
    }

    pub async fn save_audit(&self, events: &[AuditRow]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let clause = match self.backend {
            Backend::Mysql => " ON DUPLICATE KEY UPDATE id=VALUES(id)",
            _ => " ON CONFLICT(happened_at,id) DO NOTHING",
        };
        native_traffic_transaction!(self, tx, Driver, {
            // 90 行乘十列，保持在 SQLite 的保守参数上限以内。
            for chunk in events.chunks(90) {
                audit_insert::<Driver>(chunk, clause)
                    .build()
                    .execute(&mut **tx)
                    .await?;
            }
            Ok(())
        })
    }

    pub async fn audit(
        &self,
        category: &str,
        scope: Option<&str>,
        before: Option<(i64, &str)>,
        subject: Option<&str>,
        keyword: Option<&str>,
        keyword_codes: &[&str],
        limit: i64,
    ) -> Result<Vec<AuditRow>> {
        let pattern = keyword.map(crate::repository::keyword_pattern);
        macro_rules! read {
            ($pool:expr, $driver:ty) => {
                audit_select::<$driver>(
                    category,
                    scope,
                    before,
                    subject,
                    pattern.as_deref(),
                    keyword_codes,
                    limit,
                )
                .build_query_as()
                .fetch_all($pool)
                .await?
            };
        }
        Ok(match self.repository.read() {
            NativePool::Sqlite(pool) => read!(pool, sqlx::Sqlite),
            NativePool::Postgres(pool) => read!(pool, sqlx::Postgres),
            NativePool::Mysql(pool) => {
                let rows = audit_select::<sqlx::MySql>(
                    category,
                    scope,
                    before,
                    subject,
                    pattern.as_deref(),
                    keyword_codes,
                    limit,
                )
                .build()
                .fetch_all(pool)
                .await?;
                rows.iter().map(mysql_audit).collect::<sqlx::Result<_>>()?
            }
        })
    }
}

fn audit_insert<'a, DB: sqlx::Database>(events: &'a [AuditRow], conflict: &str) -> QueryBuilder<DB>
where
    &'a str: Encode<'a, DB> + Type<DB>,
    i64: Encode<'a, DB> + Type<DB>,
{
    let mut query =
        QueryBuilder::<DB>::new(format!("INSERT INTO operation_audit({AUDIT_COLUMNS}) "));
    query.push_values(events, |mut list, event| {
        list.push_bind(event.happened_at)
            .push_bind(event.id.as_str())
            .push_bind(event.category.as_str())
            .push_bind(event.owner.as_str())
            .push_bind(event.subject.as_str())
            .push_bind(event.source_addr.as_str())
            .push_bind(event.action.as_str())
            .push_bind(event.reason.as_str())
            .push_bind(event.generation.as_str())
            .push_bind(event.protocol_version.as_str());
    });
    query.push(conflict);
    query
}

fn audit_select<'a, DB: sqlx::Database>(
    category: &'a str,
    scope: Option<&'a str>,
    before: Option<(i64, &'a str)>,
    subject: Option<&'a str>,
    pattern: Option<&'a str>,
    keyword_codes: &'a [&'a str],
    limit: i64,
) -> QueryBuilder<DB>
where
    &'a str: Encode<'a, DB> + Type<DB>,
    i64: Encode<'a, DB> + Type<DB>,
{
    let mut query = QueryBuilder::<DB>::new(format!(
        "SELECT {AUDIT_COLUMNS} FROM operation_audit WHERE category="
    ));
    query.push_bind(category);
    if let Some(owner) = scope {
        query.push(" AND owner=").push_bind(owner);
    }
    if let Some(subject) = subject {
        query.push(" AND subject=").push_bind(subject);
    }
    if let Some(pattern) = pattern {
        query.push(" AND (");
        let mut fields = query.separated(" OR ");
        for column in [
            "id",
            "owner",
            "subject",
            "source_addr",
            "action",
            "reason",
            "generation",
            "protocol_version",
        ] {
            fields.push(format!("LOWER({column}) LIKE "));
            fields.push_bind_unseparated(pattern);
            fields.push_unseparated(" ESCAPE '!'");
        }
        for column in ["action", "reason"]
            .into_iter()
            .filter(|_| !keyword_codes.is_empty())
        {
            fields.push(format!("{column} IN ("));
            for (index, &code) in keyword_codes.iter().enumerate() {
                if index != 0 {
                    fields.push_unseparated(",");
                }
                fields.push_bind_unseparated(code);
            }
            fields.push_unseparated(")");
        }
        fields.push_unseparated(")");
    }
    if let Some((at, id)) = before {
        query
            .push(" AND (happened_at<")
            .push_bind(at)
            .push(" OR (happened_at=")
            .push_bind(at)
            .push(" AND id<")
            .push_bind(id)
            .push("))");
    }
    query
        .push(" ORDER BY happened_at DESC,id DESC LIMIT ")
        .push_bind(limit);
    query
}

fn mysql_audit(row: &sqlx::mysql::MySqlRow) -> sqlx::Result<AuditRow> {
    // 内置迁移为文本列使用二进制排序规则，字段仍按 UTF-8 解码。
    Ok(AuditRow {
        happened_at: row.try_get("happened_at")?,
        id: row.try_get_unchecked("id")?,
        category: row.try_get_unchecked("category")?,
        owner: row.try_get_unchecked("owner")?,
        subject: row.try_get_unchecked("subject")?,
        source_addr: row.try_get_unchecked("source_addr")?,
        action: row.try_get_unchecked("action")?,
        reason: row.try_get_unchecked("reason")?,
        generation: row.try_get_unchecked("generation")?,
        protocol_version: row.try_get_unchecked("protocol_version")?,
    })
}
