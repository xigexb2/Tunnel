//! 通过数据库游标逐批生成流量报表 CSV

use super::{ReportQuery, ReportSelection, observation::Reporting, report_selection};
use crate::ApiError;
use anyhow::{Context, Result};
use axum::{
    body::{Body, Bytes},
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt, stream};
use std::{fmt::Write, io, sync::Arc, time::Duration};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};
use tunnel_session::State;
use tunnel_storage::history::{ReportDimension, ReportPosition, ReportRow};

const PAGE_SIZE: u32 = 256;
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(110);
const MAX_JOB_BYTES: usize = 16 * 1024 * 1024;
static QUERY_SLOTS: Semaphore = Semaphore::const_new(2);

pub(in crate::operation_history::api) async fn export_report(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ReportQuery>,
) -> Result<Response, ApiError> {
    if query.limit.is_some() || query.cursor.is_some() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "导出使用完整筛选范围，请移除分页参数",
        ));
    }
    let selection = report_selection(&state, &headers, &query).await?;
    let mut export = Export::new(state, selection);
    // 先读取首批，让查询失败仍能通过普通 HTTP 错误返回给客户端。
    let first = export.next_page(true).await.map_err(|error| {
        tracing::warn!(%error, "读取首批流量报表失败");
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "暂时无法导出流量报表，请重试",
        )
    })?;
    let stream =
        stream::iter(first.map(Ok)).chain(stream::try_unfold(export, |mut export| async {
            let page = export.next_page(false).await.map_err(|error| {
                // 响应已经开始，终止消息传输，让下载方能够检测文件不完整。
                tracing::warn!(%error, "流量报表导出中断");
                io::Error::other("流量报表导出中断")
            })?;
            Ok::<_, io::Error>(page.map(|page| (page, export)))
        }));
    Ok(csv_response(Body::from_stream(stream)))
}

pub(super) fn csv_response(body: Body) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=traffic-history.csv",
            ),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn collect(
    state: Arc<State>,
    selection: ReportSelection,
) -> Result<Option<Bytes>> {
    let mut export = Export::new(state, selection);
    let mut contents = Vec::new();
    while let Some(page) = export.next_page(contents.is_empty()).await? {
        if contents.len() + page.len() > MAX_JOB_BYTES {
            return Ok(None);
        }
        contents.extend_from_slice(&page);
    }
    Ok(Some(Bytes::from(contents)))
}

struct Export {
    state: Arc<State>,
    selection: ReportSelection,
    deadline: Instant,
    after: Option<Cursor>,
    finished: bool,
}

struct Cursor {
    bucket: i64,
    owner: String,
    device: String,
}

impl Export {
    fn new(state: Arc<State>, selection: ReportSelection) -> Self {
        Self {
            state,
            selection,
            deadline: Instant::now() + EXPORT_TIMEOUT,
            after: None,
            finished: false,
        }
    }

    async fn next_page(&mut self, first: bool) -> Result<Option<Bytes>> {
        if self.finished {
            return Ok(None);
        }
        let deadline = self.deadline.min(Instant::now() + QUERY_TIMEOUT);
        let after = self.after.as_ref().map(|cursor| ReportPosition {
            bucket: cursor.bucket,
            owner: &cursor.owner,
            device: &cursor.device,
        });
        // 读取与 HTTP 消费共用同一个任务。取消响应时会一并取消查询，且批与批之间归还连接。
        let mut rows = timeout_at(deadline, async {
            let _slot = QUERY_SLOTS.acquire().await?;
            self.selection.rows(&self.state, after, PAGE_SIZE + 1).await
        })
        .await
        .context("读取流量报表超时")??;
        self.finished = rows.len() <= PAGE_SIZE as usize;
        rows.truncate(PAGE_SIZE as usize);

        let direct = self.selection.direct;
        let mut csv = if first {
            csv_header(direct, self.selection.dimension)
        } else {
            String::new()
        };
        for row in &rows {
            write_row(&mut csv, row, direct)?;
        }
        self.after = rows.pop().map(|row| Cursor {
            bucket: row.bucket,
            owner: row.owner,
            device: row.device,
        });
        Ok(Some(Bytes::from(csv)))
    }
}

fn csv_header(direct: bool, dimension: ReportDimension) -> String {
    if direct {
        "\u{feff}时间桶起点(UTC毫秒),账号,提供端设备ID,客户端自报请求字节,客户端自报响应字节,该时间桶建立且未结算的直连数,上报状态\r\n".into()
    } else {
        let label = match dimension {
            ReportDimension::Global => "全局合计",
            ReportDimension::Credential => "提供端设备ID/凭据代次",
            ReportDimension::Mapping => "穿透业务",
            ReportDimension::Endpoint => "端点",
            ReportDimension::Node => "网关节点",
            ReportDimension::Account | ReportDimension::Device => "设备ID",
        };
        format!("\u{feff}时间桶起点(UTC毫秒),账号,{label},请求字节,响应字节,请求报文,响应报文\r\n")
    }
}

fn write_identifier(csv: &mut String, value: &str) {
    // 保护表格软件中的文本字段，同时保留原值和 CSV 引号。
    let trimmed = value.trim_start_matches(|char: char| char.is_whitespace() || char == '\u{feff}');
    csv.push('"');
    if value.starts_with(['\t', '\r', '\n'])
        || trimmed.starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
    {
        csv.push('\'');
    }
    for char in value.chars() {
        if char == '"' {
            csv.push('"');
        }
        csv.push(char);
    }
    csv.push('"');
}

fn write_row(csv: &mut String, row: &ReportRow, direct: bool) -> std::fmt::Result {
    write!(csv, "{},", row.bucket)?;
    write_identifier(csv, &row.owner);
    csv.push(',');
    write_identifier(csv, &row.device);
    if direct {
        if row.has_recorded_bytes(true) {
            write!(csv, ",{},{}", row.bytes_up, row.bytes_down)?;
        } else {
            csv.push_str(",,");
        }
        write!(csv, ",{},", row.unsettled)?;
        write_identifier(csv, Reporting::from_row(row, true).direct_csv_label());
        csv.push_str("\r\n");
        Ok(())
    } else {
        write!(
            csv,
            ",{},{},{},{}\r\n",
            row.bytes_up, row.bytes_down, row.datagrams_up, row.datagrams_down
        )
    }
}
