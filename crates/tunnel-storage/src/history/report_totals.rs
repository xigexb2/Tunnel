//! 全局流量报表和时间范围合计查询。

use super::report::{ReportDimension, ReportFilter, ReportOrder, ReportRow, ReportTotals};
use crate::{Backend, Database, repository::NativePool};
use anyhow::Result;
use sqlx::{Encode, QueryBuilder, Type};

pub(super) async fn global_report(
    database: &Database,
    input: &ReportFilter<'_>,
) -> Result<Vec<ReportRow>> {
    macro_rules! fetch {
        ($pool:expr, $driver:ty) => {
            global_report_query::<$driver>(input, database.backend)
                .build_query_as::<ReportRow>()
                .fetch_all($pool)
                .await
                .map_err(Into::into)
        };
    }
    match database.repository.read() {
        NativePool::Sqlite(pool) => fetch!(pool, sqlx::Sqlite),
        NativePool::Postgres(pool) => fetch!(pool, sqlx::Postgres),
        NativePool::Mysql(pool) => fetch!(pool, sqlx::MySql),
    }
}

pub(super) async fn totals(database: &Database, input: &ReportFilter<'_>) -> Result<ReportTotals> {
    macro_rules! fetch {
        ($pool:expr, $driver:ty) => {{
            let mut query = totals_query::<$driver>(input, database.backend);
            query
                .build_query_as::<ReportTotals>()
                .fetch_one($pool)
                .await
                .map_err(Into::into)
        }};
    }
    match database.repository.read() {
        NativePool::Sqlite(pool) => fetch!(pool, sqlx::Sqlite),
        NativePool::Postgres(pool) => fetch!(pool, sqlx::Postgres),
        NativePool::Mysql(pool) => fetch!(pool, sqlx::MySql),
    }
}

impl Database {
    /// 按同一筛选条件读取完整时间范围合计，避免把当前页误当成总量。
    pub async fn flow_report_totals(&self, input: ReportFilter<'_>) -> Result<ReportTotals> {
        totals(self, &input).await
    }
}

fn global_report_query<'a, DB: sqlx::Database>(
    input: &ReportFilter<'a>,
    backend: Backend,
) -> QueryBuilder<DB>
where
    &'a str: Encode<'a, DB> + Type<DB>,
    i64: Encode<'a, DB> + Type<DB>,
{
    let mut query = QueryBuilder::<DB>::new(
        "SELECT '' AS report_owner,'' AS report_device,bucket,SUM(bytes_up) AS bytes_up,SUM(bytes_down) AS bytes_down,SUM(datagrams_up) AS datagrams_up,SUM(datagrams_down) AS datagrams_down,0 AS unsettled FROM flow_history WHERE period=",
    );
    query
        .push_bind(input.period)
        .push(" AND device='' AND bucket>=")
        .push_bind(input.from)
        .push(" AND bucket<")
        .push_bind(input.until);
    if let Some(owner) = input.scope {
        query.push(" AND owner=").push_bind(owner);
    }
    if let Some(pattern) = input.keyword_pattern {
        super::report::append_keyword(&mut query, input, backend, pattern);
    }
    if let Some(after) = &input.after {
        query
            .push(match input.order {
                ReportOrder::Newest => " AND bucket<",
                ReportOrder::Oldest => " AND bucket>",
            })
            .push_bind(after.bucket);
    }
    query.push(" GROUP BY bucket ORDER BY bucket ");
    query.push(match input.order {
        ReportOrder::Newest => "DESC",
        ReportOrder::Oldest => "ASC",
    });
    query.push(" LIMIT ").push_bind(i64::from(input.limit));
    query
}

fn totals_query<'a, DB: sqlx::Database>(
    input: &ReportFilter<'a>,
    backend: Backend,
) -> QueryBuilder<DB>
where
    &'a str: Encode<'a, DB> + Type<DB>,
    i64: Encode<'a, DB> + Type<DB>,
{
    let attribute = input.dimension.attributed();
    let table = if attribute.is_some() {
        "flow_attributed_history"
    } else if input.direct {
        "flow_direct_history h"
    } else {
        "flow_history"
    };
    let mut query = QueryBuilder::<DB>::new(
        "SELECT COALESCE(SUM(bytes_up),0) AS bytes_up,COALESCE(SUM(bytes_down),0) AS bytes_down,",
    );
    if attribute.is_some() || !input.direct {
        query.push("COALESCE(SUM(datagrams_up),0) AS datagrams_up,COALESCE(SUM(datagrams_down),0) AS datagrams_down,");
    } else {
        query.push("0 AS datagrams_up,0 AS datagrams_down,");
    }
    if input.direct {
        query.push("COALESCE(SUM(starts-finishes),0) AS unsettled FROM ");
    } else {
        query.push("0 AS unsettled FROM ");
    }
    query
        .push(table)
        .push(" WHERE period=")
        .push_bind(input.period);
    if let Some(dimension) = attribute {
        query.push(" AND dimension=").push_bind(dimension);
        if let Some(resource) = input.resource {
            query.push(" AND resource=").push_bind(resource);
        }
    } else if input.dimension == ReportDimension::Global {
        query.push(" AND device=''");
    } else {
        match input.device {
            Some(device) => query.push(" AND device=").push_bind(device),
            None if input.dimension == ReportDimension::Device => query.push(" AND device<>''"),
            None => query.push(" AND device=''"),
        };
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
        super::report::append_keyword(&mut query, input, backend, pattern);
    }
    query
}
