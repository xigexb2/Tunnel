//! 用户和设备流量历史的稳定分页读取

use crate::Database;
use anyhow::{Context, Result};
use sqlx::{Any, Execute, FromRow, QueryBuilder};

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
    pub by_device: bool,
    pub direct: bool,
    pub from: i64,
    pub until: i64,
    /// 上页末行的位置，按时间倒序、账号与设备升序继续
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
    pub async fn flow_report(&self, input: ReportFilter<'_>) -> Result<Vec<ReportRow>> {
        let statement = if input.direct {
            "SELECT owner,device,bucket,bytes_up,bytes_down,bytes_up-bytes_up AS datagrams_up,bytes_down-bytes_down AS datagrams_down,starts AS unsettled,finishes FROM flow_direct_history WHERE period="
        } else {
            "SELECT owner,device,bucket,bytes_up,bytes_down,datagrams_up,datagrams_down,bytes_up-bytes_up AS unsettled FROM flow_history WHERE period="
        };
        let mut query = QueryBuilder::<Any>::new(statement);
        query.push_bind(input.period);
        match input.device {
            Some(device) => {
                query.push(" AND device=").push_bind(device);
            }
            None if input.by_device => {
                query.push(" AND device<>''");
            }
            None => {
                query.push(" AND device=''");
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
                .push(" AND (bucket<")
                .push_bind(after.bucket)
                .push(" OR (bucket=")
                .push_bind(after.bucket)
                .push(" AND (owner>")
                .push_bind(after.owner)
                .push(" OR (owner=")
                .push_bind(after.owner)
                .push(" AND device>")
                .push_bind(after.device)
                .push("))))");
        }
        query
            .push(" ORDER BY bucket DESC,owner,device LIMIT ")
            .push_bind(i64::from(input.limit));
        let adapted = self.adapt_sql(query.sql()).into_owned();
        let arguments = query
            .build()
            .take_arguments()
            .map_err(sqlx::Error::Encode)?
            .context("缺少历史查询参数")?;
        if input.direct {
            let rows: Vec<DirectReportRow> = sqlx::query_as_with(&adapted, arguments)
                .fetch_all(&self.pool)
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
            .fetch_all(&self.pool)
            .await?)
    }
}
