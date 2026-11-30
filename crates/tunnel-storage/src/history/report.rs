//! 用户和设备流量历史的稳定分页读取

use crate::Database;
use anyhow::{Context, Result};
use serde::Deserialize;
use sqlx::{Any, Execute, FromRow, QueryBuilder};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReportDimension {
    Account,
    Device,
    Credential,
    Mapping,
    Node,
}

impl ReportDimension {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Device => "device",
            Self::Credential => "credential",
            Self::Mapping => "mapping",
            Self::Node => "node",
        }
    }

    pub const fn attributed(self) -> Option<&'static str> {
        match self {
            Self::Account | Self::Device => None,
            _ => Some(self.name()),
        }
    }
}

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

#[derive(FromRow)]
pub struct ReportRow {
    pub owner: String,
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

#[derive(FromRow)]
struct DirectReportRow {
    #[sqlx(flatten)]
    row: ReportRow,
    finishes: i64,
}

impl ReportRow {
    pub fn has_recorded_bytes(&self, direct: bool) -> bool {
        !direct || self.unsettled == 0 || self.bytes_up != 0 || self.bytes_down != 0
    }
}

pub struct ReportFilter<'a> {
    pub period: &'a str,
    pub scope: Option<&'a str>,
    pub device: Option<&'a str>,
    pub dimension: ReportDimension,
    pub resource: Option<&'a str>,
    pub direct: bool,
    pub from: i64,
    pub until: i64,
    pub order: ReportOrder,
    /// 上页末行的位置，按所选时间方向和账号、资源升序继续
    pub after: Option<ReportPosition<'a>>,
    /// 本次最多读取的行数，包含调用方预留的探测行
    pub limit: u32,
}

pub struct ReportPosition<'a> {
    pub bucket: i64,
    pub owner: &'a str,
    pub device: &'a str,
}

impl Database {
    pub async fn owns_flow_history(&self, owner: &str, device: &str) -> Result<bool> {
        let query = self.sql(
            "SELECT device FROM flow_history WHERE period='month' AND owner=? AND device=? UNION ALL SELECT device FROM flow_direct_history WHERE period='month' AND owner=? AND device=? LIMIT 1",
        );
        Ok(sqlx::query_scalar::<_, String>(&query)
            .bind(owner)
            .bind(device)
            .bind(owner)
            .bind(device)
            .fetch_optional(self.read_pool())
            .await?
            .is_some())
    }

    pub async fn flow_report(&self, input: ReportFilter<'_>) -> Result<Vec<ReportRow>> {
        let attribute = input.dimension.attributed();
        let statement = if attribute.is_some() {
            "SELECT owner,resource AS device,bucket,bytes_up,bytes_down,datagrams_up,datagrams_down,bytes_up-bytes_up AS unsettled FROM flow_attributed_history WHERE period="
        } else if input.direct {
            concat!(
                "SELECT h.owner,h.device,h.bucket,h.bytes_up,h.bytes_down,h.bytes_up-h.bytes_up AS datagrams_up,",
                "h.bytes_down-h.bytes_down AS datagrams_down,h.starts AS unsettled,h.finishes,",
                "COALESCE((SELECT matched FROM flow_direct_audit_history a WHERE a.period=h.period AND a.owner=h.owner AND a.device=h.device AND a.bucket=h.bucket),h.starts-h.starts) AS provider_matched,",
                "COALESCE((SELECT mismatched FROM flow_direct_audit_history a WHERE a.period=h.period AND a.owner=h.owner AND a.device=h.device AND a.bucket=h.bucket),h.starts-h.starts) AS provider_mismatched ",
                "FROM flow_direct_history h WHERE period="
            )
        } else {
            "SELECT owner,device,bucket,bytes_up,bytes_down,datagrams_up,datagrams_down,bytes_up-bytes_up AS unsettled FROM flow_history WHERE period="
        };
        let mut query = QueryBuilder::<Any>::new(statement);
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
        if let Some(after) = input.after {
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
        query
            .push(match input.order {
                ReportOrder::Newest => " ORDER BY bucket DESC,owner,",
                ReportOrder::Oldest => " ORDER BY bucket ASC,owner,",
            })
            .push(if attribute.is_some() {
                "resource LIMIT "
            } else {
                "device LIMIT "
            })
            .push_bind(i64::from(input.limit));
        let adapted = self.adapt_sql(query.sql()).into_owned();
        let arguments = query
            .build()
            .take_arguments()
            .map_err(sqlx::Error::Encode)?
            .context("缺少历史查询参数")?;
        if input.direct {
            let rows: Vec<DirectReportRow> = sqlx::query_as_with(&adapted, arguments)
                .fetch_all(self.read_pool())
                .await?;
            // 只校验本页的计数，避免数据库在应用排序和行数上限之前计算差值。
            return rows
                .into_iter()
                .map(|DirectReportRow { mut row, finishes }| {
                    row.unsettled = row
                        .unsettled
                        .checked_sub(finishes)
                        .context("直连流量未结算计数超出范围")?;
                    Ok(row)
                })
                .collect();
        }
        Ok(sqlx::query_as_with(&adapted, arguments)
            .fetch_all(self.read_pool())
            .await?)
    }
}
