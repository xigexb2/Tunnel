//! 用户和设备流量历史的稳定分页读取

use crate::{Database, repository::NativePool};
use anyhow::{Context, Result};
use serde::Deserialize;
use sqlx::{Encode, FromRow, QueryBuilder, Type};

/// 选择账号、客户端或映射作为流量报表统计维度
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReportDimension {
    Global,
    Account,
    Device,
    Credential,
    Mapping,
    Endpoint,
    Node,
}

impl ReportDimension {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Account => "account",
            Self::Device => "device",
            Self::Credential => "credential",
            Self::Mapping => "mapping",
            Self::Endpoint => "endpoint",
            Self::Node => "node",
        }
    }

    pub const fn attributed(self) -> Option<&'static str> {
        match self {
            Self::Global | Self::Account | Self::Device => None,
            _ => Some(self.name()),
        }
    }
}

/// 流量报表查询使用的稳定排序方式
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportOrder {
    #[default]
    Newest,
    Oldest,
}

impl ReportOrder {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Newest => "newest",
            Self::Oldest => "oldest",
        }
    }
}

/// 一次聚合统计，按时间桶保存已计量字节、数据报及未结算状态
#[derive(FromRow)]
pub struct ReportRow {
    #[sqlx(rename = "report_owner")]
    pub owner: String,
    #[sqlx(rename = "report_device")]
    pub device: String,
    pub bucket: i64,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub datagrams_up: i64,
    pub datagrams_down: i64,
    pub unsettled: i64,
    #[sqlx(default)]
    pub provider_matched: i64,
    #[sqlx(default)]
    pub provider_mismatched: i64,
}

/// 所选时间范围的完整合计，不受当前分页限制。
#[derive(Default, FromRow)]
pub struct ReportTotals {
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub datagrams_up: i64,
    pub datagrams_down: i64,
    pub unsettled: i64,
}

#[derive(FromRow)]
struct DirectReportRow {
    #[sqlx(flatten)]
    row: ReportRow,
    finishes: i64,
}

impl ReportRow {
    /// 判断未结算直连统计是否已有可报告的字节计数
    pub fn has_recorded_bytes(&self, direct: bool) -> bool {
        !direct || self.unsettled == 0 || self.bytes_up != 0 || self.bytes_down != 0
    }
}

/// 借用流量查询的维度、时间窗口、资源作用域及分页参数
pub struct ReportFilter<'a> {
    pub period: &'a str,
    pub scope: Option<&'a str>,
    pub device: Option<&'a str>,
    pub dimension: ReportDimension,
    pub resource: Option<&'a str>,
    /// 已转义的包含匹配模式，空值表示查询完整范围
    pub keyword_pattern: Option<&'a str>,
    pub direct: bool,
    pub from: i64,
    pub until: i64,
    pub order: ReportOrder,
    /// 上页末行的位置，按所选时间方向和账号、资源升序继续
    pub after: Option<ReportPosition<'a>>,
    /// 本次最多读取的行数，包含调用方预留的探测行
    pub limit: u32,
}

/// 用于继续读取同一排序下的报表边界
pub struct ReportPosition<'a> {
    pub bucket: i64,
    pub owner: &'a str,
    pub device: &'a str,
}

impl Database {
    /// 核对历史中某客户端的流量归属，供账号范围报表校验
    pub async fn owns_flow_history(&self, owner: &str, device: &str) -> Result<bool> {
        let query = self.sql(
            "SELECT 1 FROM flow_history WHERE period='month' AND owner=? AND device=? UNION ALL SELECT 1 FROM flow_direct_history WHERE period='month' AND owner=? AND device=? LIMIT 1",
        );
        macro_rules! exists {
            ($pool:expr) => {
                sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(&*query))
                    .bind(owner)
                    .bind(device)
                    .bind(owner)
                    .bind(device)
                    .fetch_optional($pool)
                    .await?
                    .is_some()
            };
        }
        Ok(match self.repository.read() {
            NativePool::Sqlite(pool) => exists!(pool),
            NativePool::Postgres(pool) => exists!(pool),
            NativePool::Mysql(pool) => exists!(pool),
        })
    }

    /// 按账号作用域和查询维度汇总时间桶，支持带位置的分页读取
    pub async fn flow_report(&self, input: ReportFilter<'_>) -> Result<Vec<ReportRow>> {
        if input.dimension == ReportDimension::Global && !input.direct {
            return super::report_totals::global_report(self, &input).await;
        }
        macro_rules! fetch {
            ($pool:expr, $driver:ty) => {{
                let mut query = report_query::<$driver>(&input, self.backend);
                if input.direct {
                    let rows = query
                        .build_query_as::<DirectReportRow>()
                        .fetch_all($pool)
                        .await?;
                    settle(rows)
                } else {
                    Ok(query.build_query_as::<ReportRow>().fetch_all($pool).await?)
                }
            }};
        }
        match self.repository.read() {
            NativePool::Sqlite(pool) => fetch!(pool, sqlx::Sqlite),
            NativePool::Postgres(pool) => fetch!(pool, sqlx::Postgres),
            NativePool::Mysql(pool) => fetch!(pool, sqlx::MySql),
        }
    }
}

fn report_query<'a, DB: sqlx::Database>(
    input: &ReportFilter<'a>,
    backend: crate::Backend,
) -> QueryBuilder<DB>
where
    &'a str: Encode<'a, DB> + Type<DB>,
    i64: Encode<'a, DB> + Type<DB>,
{
    let attribute = input.dimension.attributed();
    let statement = if attribute.is_some() {
        "bucket,bytes_up,bytes_down,datagrams_up,datagrams_down,bytes_up-bytes_up AS unsettled FROM flow_attributed_history WHERE period="
    } else if input.direct {
        concat!(
            "h.bucket,h.bytes_up,h.bytes_down,h.bytes_up-h.bytes_up AS datagrams_up,",
            "h.bytes_down-h.bytes_down AS datagrams_down,h.starts AS unsettled,h.finishes,",
            "h.period,h.owner,h.device FROM flow_direct_history h WHERE period="
        )
    } else {
        "bucket,bytes_up,bytes_down,datagrams_up,datagrams_down,bytes_up-bytes_up AS unsettled FROM flow_history WHERE period="
    };
    // 原生驱动依据当前方言生成绑定参数。
    // MySQL 历史标识按二进制排序存储。只转换输出，游标和比较继续使用原列。
    let identifiers = match (backend, attribute.is_some()) {
        (crate::Backend::Mysql, true) => {
            "SELECT CONVERT(owner USING utf8mb4) COLLATE utf8mb4_0900_ai_ci AS report_owner,CONVERT(resource USING utf8mb4) COLLATE utf8mb4_0900_ai_ci AS report_device,"
        }
        (crate::Backend::Mysql, false) => {
            "SELECT CONVERT(owner USING utf8mb4) COLLATE utf8mb4_0900_ai_ci AS report_owner,CONVERT(device USING utf8mb4) COLLATE utf8mb4_0900_ai_ci AS report_device,"
        }
        (_, true) => "SELECT owner AS report_owner,resource AS report_device,",
        (_, false) => "SELECT owner AS report_owner,device AS report_device,",
    };
    let mut query = QueryBuilder::<DB>::new(if input.direct {
        // 先取当前页，再按主键一次读取两项核对计数。
        "SELECT p.report_owner,p.report_device,p.bucket,p.bytes_up,p.bytes_down,
         p.datagrams_up,p.datagrams_down,p.unsettled,p.finishes,
         COALESCE(a.matched,p.unsettled-p.unsettled) AS provider_matched,
         COALESCE(a.mismatched,p.unsettled-p.unsettled) AS provider_mismatched FROM ("
    } else {
        ""
    });
    query.push(identifiers);
    query.push(statement);
    query.push_bind(input.period);
    if let Some(dimension) = attribute {
        query.push(" AND dimension=").push_bind(dimension);
        if let Some(resource) = input.resource {
            query.push(" AND resource=").push_bind(resource);
        }
    } else {
        match input.device {
            Some(device) => {
                query.push(" AND device=").push_bind(device);
            }
            None if input.dimension == ReportDimension::Device => {
                query.push(" AND device<>''");
            }
            None => {
                query.push(" AND device=''");
            }
        }
    }
    if let Some(owner) = input.scope {
        query.push(" AND owner=").push_bind(owner);
    }
    query
        .push(" AND bucket>=")
        .push_bind(input.from)
        .push(" AND bucket<")
        .push_bind(input.until);
    if let Some(pattern) = input.keyword_pattern {
        append_keyword(&mut query, input, backend, pattern);
    }
    if let Some(after) = &input.after {
        // 同一时间桶可能包含多个账号和设备，续页必须使用完整排序键
        query
            .push(match input.order {
                ReportOrder::Newest => " AND (bucket<",
                ReportOrder::Oldest => " AND (bucket>",
            })
            .push_bind(after.bucket)
            .push(" OR (bucket=")
            .push_bind(after.bucket)
            .push(" AND (owner>")
            .push_bind(after.owner)
            .push(" OR (owner=")
            .push_bind(after.owner)
            .push(if attribute.is_some() {
                " AND resource>"
            } else {
                " AND device>"
            })
            .push_bind(after.device)
            .push("))))");
    }
    let order = match input.order {
        ReportOrder::Newest => " ORDER BY bucket DESC,owner,",
        ReportOrder::Oldest => " ORDER BY bucket ASC,owner,",
    };
    query
        .push(order)
        .push(if attribute.is_some() {
            "resource LIMIT "
        } else {
            "device LIMIT "
        })
        .push_bind(i64::from(input.limit));
    if input.direct {
        query
            .push(") p LEFT JOIN flow_direct_audit_history a USING(period,owner,device,bucket)")
            .push(order)
            .push("device");
    }
    query
}

pub(super) fn append_keyword<'a, DB: sqlx::Database>(
    query: &mut QueryBuilder<DB>,
    input: &ReportFilter<'a>,
    backend: crate::Backend,
    pattern: &'a str,
) where
    &'a str: Encode<'a, DB> + Type<DB>,
{
    let from = if input.dimension.attributed().is_some() {
        "flow_attributed_history"
    } else if input.direct {
        "h"
    } else {
        "flow_history"
    };
    let dimension_key = match input.dimension {
        ReportDimension::Account => None,
        ReportDimension::Device => Some("device"),
        _ => Some("resource"),
    };
    let expression = |column: &str| match backend {
        crate::Backend::Mysql => format!("LOWER(CONVERT({from}.{column} USING utf8mb4))"),
        _ => format!("LOWER({from}.{column})"),
    };
    query
        .push(" AND (")
        .push(expression("owner"))
        .push(" LIKE ")
        .push_bind(pattern)
        .push(" ESCAPE '!'");
    if let Some(key) = dimension_key {
        query
            .push(" OR ")
            .push(expression(key))
            .push(" LIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '!'");
    }
    // 名称只取当前仍归属于采集账号的客户端，历史标识始终可以搜索
    if input.dimension == ReportDimension::Device {
        query
            .push(" OR EXISTS (SELECT 1 FROM clients d JOIN client_owners o ON o.client_id=d.id WHERE d.id=")
            .push(format!("{from}.device AND o.owner={from}.owner AND LOWER(d.label) LIKE "))
            .push_bind(pattern)
            .push(" ESCAPE '!')");
    }
    query.push(")");
}

fn settle(rows: Vec<DirectReportRow>) -> Result<Vec<ReportRow>> {
    // 只校验本页的计数，避免在数据库应用排序和行数上限前计算差值。
    rows.into_iter()
        .map(|DirectReportRow { mut row, finishes }| {
            row.unsettled = row
                .unsettled
                .checked_sub(finishes)
                .context("直连流量未结算计数超出范围")?;
            Ok(row)
        })
        .collect()
}
