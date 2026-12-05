//! 管理台按账号、资源或操作编号查询有界历史分页。

use super::{ConfigurationEvent, Phase, ResourceKind};
use crate::Database;
use crate::repository::native_read;
use anyhow::Result;
use serde::Serialize;

/// 配置回执查询的账号范围、过滤条件及分页选项
#[derive(Default)]
pub struct HistoryFilter<'a> {
    pub owner: Option<&'a str>,
    pub kind: Option<ResourceKind>,
    pub resource: Option<&'a str>,
    pub device: Option<&'a str>,
    pub operation_id: Option<&'a str>,
    pub keyword: Option<&'a str>,
    pub keyword_codes: &'a [&'a str],
    pub phase: Option<Phase>,
}

/// 按过滤条件切分的配置回执与总数信息
#[derive(Serialize)]
pub struct HistoryPage {
    pub items: Vec<ConfigurationEvent>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

impl Database {
    /// 查询当前账号可见的配置回执，按稳定顺序分页
    pub async fn configuration_history(
        &self,
        filter: HistoryFilter<'_>,
        page: i64,
        page_size: i64,
    ) -> Result<HistoryPage> {
        let filters = [
            ("owner", filter.owner),
            ("kind", filter.kind.map(ResourceKind::name)),
            ("resource", filter.resource),
            ("device", filter.device),
            ("operation_id", filter.operation_id),
            ("phase", filter.phase.map(Phase::name)),
        ];
        let mut predicate = String::from(" FROM configuration_events WHERE 1=1");
        for (column, value) in &filters {
            if value.is_some() {
                predicate.push_str(" AND ");
                predicate.push_str(column);
                predicate.push_str("=?");
            }
        }
        let pattern = filter.keyword.map(crate::repository::keyword_pattern);
        let revision = if matches!(self.backend, crate::Backend::Mysql) {
            "CAST(revision AS CHAR)"
        } else {
            "CAST(revision AS TEXT)"
        };
        let columns = [
            "owner",
            "resource",
            "device",
            "session",
            "operation_id",
            "kind",
            "phase",
            "action",
            "result",
            revision,
        ];
        let code_columns = ["kind", "phase", "action", "result"];
        if pattern.is_some() {
            predicate.push_str(" AND (");
            for (index, column) in columns.iter().enumerate() {
                if index != 0 {
                    predicate.push_str(" OR ");
                }
                predicate.push_str(&format!("LOWER({column}) LIKE ? ESCAPE '!'"));
            }
            if !filter.keyword_codes.is_empty() {
                let placeholders = vec!["?"; filter.keyword_codes.len()].join(",");
                for column in code_columns {
                    predicate.push_str(&format!(" OR {column} IN ({placeholders})"));
                }
            }
            predicate.push(')');
        }
        let count = format!("SELECT CAST(COUNT(*) AS BIGINT){predicate}");
        let count = if matches!(self.backend, crate::Backend::Mysql) {
            count.replace("AS BIGINT", "AS SIGNED")
        } else {
            count
        };
        // 同一毫秒的事务事件按处理阶段排序，额外键保证结果顺序稳定。
        let select = format!(
            "SELECT *{predicate} ORDER BY happened_at DESC,operation_id DESC, \
             CASE phase WHEN 'persisted' THEN 0 WHEN 'dispatched' THEN 1 \
             WHEN 'prepared' THEN 2 WHEN 'committed' THEN 3 ELSE 4 END DESC, \
             device DESC,session DESC,phase DESC LIMIT ? OFFSET ?",
        );
        let count = self.adapt_sql(&count);
        let select = self.adapt_sql(&select);
        let offset = (page - 1) * page_size;
        let (total, items) = native_read!(self, pool, {
            let mut total_query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count));
            let mut items_query = sqlx::query_as(sqlx::AssertSqlSafe(&*select));
            for value in filters.into_iter().filter_map(|(_, value)| value) {
                total_query = total_query.bind(value);
                items_query = items_query.bind(value);
            }
            if let Some(pattern) = pattern.as_deref() {
                for _ in columns {
                    total_query = total_query.bind(pattern);
                    items_query = items_query.bind(pattern);
                }
                for _ in code_columns {
                    for &code in filter.keyword_codes {
                        total_query = total_query.bind(code);
                        items_query = items_query.bind(code);
                    }
                }
            }
            tokio::try_join!(
                total_query.fetch_one(pool),
                items_query.bind(page_size).bind(offset).fetch_all(pool),
            )?
        });
        Ok(HistoryPage {
            items,
            total,
            page,
            page_size,
        })
    }
}
