//! 在有界的客户端日志保留区间内搜索和分页。

use super::DeviceLog;
use crate::{
    Backend, Database,
    repository::{keyword_pattern, native_read},
};
use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::Row;

const HISTORY_SQL: &str = "
    WITH retained AS (
        SELECT log_cursor,happened_at,occurred_at,event,log_level,dropped
        FROM device_log_rows WHERE device=?
    ), filtered AS (
        SELECT * FROM retained
        WHERE (?='' OR log_level=?)
          AND (?='' OR LOWER(event) LIKE ? ESCAPE '!' OR LOWER(log_level) LIKE ? ESCAPE '!'
              OR CASE event
                  WHEN 'control_connected' THEN '客户端控制连接已建立'
                  WHEN 'control_disconnected' THEN '客户端控制连接已断开'
                  WHEN 'runtime_applied' THEN '客户端扩展配置已应用'
                  WHEN 'runtime_apply_failed' THEN '客户端扩展配置应用失败'
                  WHEN 'visitor_config_rejected' THEN '客户端拒绝访问配置'
                  WHEN 'identity_rotated' THEN '客户端身份已轮换'
                  WHEN 'identity_rotation_failed' THEN '客户端身份轮换失败'
                  WHEN 'work_relay_failed' THEN '工作中继失败'
                  WHEN 'work_target_unavailable' THEN '业务目标不可达'
                  WHEN 'log_records_dropped' THEN '客户端日志缓冲区已满'
              END LIKE ? ESCAPE '!'
              OR CASE log_level
                  WHEN 'info' THEN '信息'
                  WHEN 'warn' THEN '警告'
                  WHEN 'error' THEN '错误'
              END LIKE ? ESCAPE '!')
    ), page_rows AS (
        SELECT * FROM filtered ORDER BY log_cursor DESC LIMIT ? OFFSET ?
    ), summary AS (
        SELECT CAST(COUNT(*) AS BIGINT) AS total FROM filtered
    ), drop_summary AS (
        SELECT CAST(COALESCE(SUM(dropped), 0) AS BIGINT) AS retained_dropped FROM retained
    )
    SELECT s.total,d.retained_dropped,p.* FROM summary s CROSS JOIN drop_summary d
    LEFT JOIN page_rows p ON 1=1 ORDER BY p.log_cursor DESC
";

/// 账号范围内的设备日志历史页，含用于连续读取的游标
#[derive(Serialize)]
pub struct DeviceLogHistory {
    pub items: Vec<DeviceLog>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
    pub retained_dropped: i64,
}

impl Database {
    /// 读取当前账号下的日志历史，设备过滤仍受账号归属约束
    pub async fn device_log_history(
        &self,
        device: &str,
        keyword: &str,
        level: &str,
        page: i64,
        page_size: i64,
    ) -> Result<DeviceLogHistory> {
        let pattern = keyword_pattern(keyword);
        let statement = match self.backend {
            Backend::Mysql => HISTORY_SQL.replace("AS BIGINT", "AS SIGNED"),
            _ => HISTORY_SQL.to_owned(),
        };
        let statement = self.adapt_sql(&statement);
        let offset = (page - 1) * page_size;
        // 匹配总数、丢弃数和当前页取自同一快照，且仅扫描该客户端保留的记录。
        native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(device)
                .bind(level)
                .bind(level)
                .bind(keyword)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(page_size)
                .bind(offset)
                .fetch_all(pool)
                .await?;
            let summary = rows.first().context("客户端日志查询缺少汇总行")?;
            let total = summary.try_get("total")?;
            let retained_dropped = summary.try_get("retained_dropped")?;
            let mut items = Vec::with_capacity(rows.len());
            for row in rows {
                if let Some(cursor) = row.try_get::<Option<i64>, _>("log_cursor")? {
                    items.push(DeviceLog {
                        cursor,
                        happened_at: row.try_get("happened_at")?,
                        occurred_at: row.try_get("occurred_at")?,
                        event: row.try_get_unchecked("event")?,
                        level: row.try_get_unchecked("log_level")?,
                        dropped: row.try_get("dropped")?,
                    });
                }
            }
            Ok(DeviceLogHistory {
                items,
                total,
                page,
                page_size,
                retained_dropped,
            })
        })
    }
}
