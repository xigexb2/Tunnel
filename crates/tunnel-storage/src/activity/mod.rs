//! 连接活动日志的持久化模型、筛选查询和保留期清理。

use crate::Database;
use crate::repository::{native_read, native_write};
use crate::write_queue::Lane;
use anyhow::{Result, ensure};
mod activity_cidr;
mod model;
mod schema;
use activity_cidr::cidr_contains;
pub use model::{ActivityCreate, ActivityFilter, ActivityFinish, ActivityLog, ActivityPage};
pub(crate) use schema::{INDEXES, SCHEMA};

/// 活动日志保留设置存放的运行状态命名空间和键。
pub const ACTIVITY_SETTINGS_NAMESPACE: &str = "activity";
pub const ACTIVITY_RETENTION_KEY: &str = "retention_days";
pub const DEFAULT_ACTIVITY_RETENTION_DAYS: u16 = 30;
pub const MIN_ACTIVITY_RETENTION_DAYS: u16 = 1;
pub const MAX_ACTIVITY_RETENTION_DAYS: u16 = 3650;
/// CIDR 过滤采用小批量键集分页，避免一次性加载整张活动日志表。
const CIDR_SCAN_BATCH_SIZE: i64 = 256;

impl Database {
    /// 仅按所属账号与设备编号查询名称，避免读取整份设备目录或认证信息。
    pub async fn activity_client_name(&self, owner: &str, client: &str) -> Result<Option<String>> {
        use sqlx::Row;
        let sql = self.sql("SELECT d.label FROM clients d JOIN client_owners o ON d.id=o.client_id WHERE o.owner=? AND d.id=?");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(client)
                .fetch_optional(pool)
                .await?
                .map(|row| row.try_get_unchecked("label"))
                .transpose()?
        }))
    }

    pub async fn activity_retention_days(&self) -> Result<u16> {
        let value = self
            .runtime_value_or_initialize(
                ACTIVITY_SETTINGS_NAMESPACE,
                ACTIVITY_RETENTION_KEY,
                DEFAULT_ACTIVITY_RETENTION_DAYS.to_string().as_bytes(),
            )
            .await?;
        let text =
            std::str::from_utf8(&value).map_err(|_| anyhow::anyhow!("活动日志保留设置损坏"))?;
        let days = text
            .parse::<u16>()
            .map_err(|_| anyhow::anyhow!("活动日志保留天数无效"))?;
        ensure!(
            (MIN_ACTIVITY_RETENTION_DAYS..=MAX_ACTIVITY_RETENTION_DAYS).contains(&days),
            "活动日志保留天数超出范围"
        );
        Ok(days)
    }

    pub async fn save_activity_retention_days(&self, days: u16) -> Result<u16> {
        ensure!(
            (MIN_ACTIVITY_RETENTION_DAYS..=MAX_ACTIVITY_RETENTION_DAYS).contains(&days),
            "活动日志保留天数超出范围"
        );
        self.set_runtime_value(
            ACTIVITY_SETTINGS_NAMESPACE,
            ACTIVITY_RETENTION_KEY,
            days.to_string().as_bytes(),
        )
        .await?;
        Ok(days)
    }
    pub async fn insert_activity(&self, input: &ActivityCreate) -> Result<()> {
        ensure!(
            !input.id.is_empty() && input.id.len() <= 36,
            "活动日志编号无效"
        );
        ensure!(input.started_at > 0, "活动日志开始时间无效");
        ensure!(
            matches!(
                input.route_mode.as_str(),
                "" | "endpoint_direct" | "server_relay"
            ),
            "活动日志 Endpoint 路径状态无效"
        );
        ensure!(
            !input.endpoint_id.is_empty() || input.route_mode.is_empty(),
            "服务器入口不能带 Endpoint 路径状态"
        );
        let sql = self.sql("INSERT INTO connection_activity
            (id,owner,mapping_path,mapping_label,mapping_kind,transport,public_route,provider,provider_label,visitor,visitor_label,target,source_ip,source_port,source_address,ip_country,ip_region,ip_isp,ip_asn,security_group_id,security_group_name,security_action,security_rule_index,security_rule_cidr,security_rule_action,security_protocol,security_port_start,security_port_end,started_at,established_at,disconnected_at,duration_ms,bytes_up,bytes_down,datagrams_up,datagrams_down,status,close_reason,endpoint_id,endpoint_label,endpoint_path,route_mode)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, ?,NULL,0,0,0,0,0,?,?,?,?,?,?)");
        native_write!(self, Lane::Traffic, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(&input.id)
                .bind(&input.owner)
                .bind(&input.mapping_path)
                .bind(&input.mapping_label)
                .bind(&input.mapping_kind)
                .bind(&input.transport)
                .bind(&input.public_route)
                .bind(&input.provider)
                .bind(&input.provider_label)
                .bind(&input.visitor)
                .bind(&input.visitor_label)
                .bind(&input.target)
                .bind(&input.source_ip)
                .bind(input.source_port)
                .bind(&input.source_address)
                .bind(&input.ip_country)
                .bind(&input.ip_region)
                .bind(&input.ip_isp)
                .bind(&input.ip_asn)
                .bind(&input.security_group_id)
                .bind(&input.security_group_name)
                .bind(&input.security_action)
                .bind(input.security_rule_index)
                .bind(&input.security_rule_cidr)
                .bind(&input.security_rule_action)
                .bind(&input.security_protocol)
                .bind(input.security_port_start)
                .bind(input.security_port_end)
                .bind(input.started_at)
                .bind(input.established_at)
                .bind(&input.status)
                .bind("")
                .bind(&input.endpoint_id)
                .bind(&input.endpoint_label)
                .bind(&input.endpoint_path)
                .bind(&input.route_mode)
                .execute(connection)
                .await?;
            Ok(())
        })
    }
    /// 以活动编号幂等更新连接终态和流量统计，找不到记录时返回 false。
    pub async fn finish_activity(
        &self,
        id: &str,
        finish: ActivityFinish,
        status: &str,
        reason: &str,
    ) -> Result<bool> {
        ensure!(finish.disconnected_at > 0, "活动日志结束时间无效");
        ensure!(
            finish.duration_ms >= 0 && finish.bytes_up >= 0 && finish.bytes_down >= 0,
            "活动日志统计不能为负数"
        );
        let sql = self.sql("UPDATE connection_activity SET established_at=?,disconnected_at=?,duration_ms=?,bytes_up=?,bytes_down=?,datagrams_up=?,datagrams_down=?,status=?,close_reason=? WHERE id=?");
        native_write!(self, Lane::Traffic, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(finish.established_at)
                .bind(finish.disconnected_at)
                .bind(finish.duration_ms)
                .bind(finish.bytes_up)
                .bind(finish.bytes_down)
                .bind(finish.datagrams_up)
                .bind(finish.datagrams_down)
                .bind(status)
                .bind(reason)
                .bind(id)
                .execute(connection)
                .await?
                .rows_affected()
                == 1)
        })
    }

    /// 记录连接建立时间，并将连接状态切换为已建立。
    pub async fn establish_activity(&self, id: &str, established_at: i64) -> Result<bool> {
        ensure!(established_at > 0, "活动日志建立时间无效");
        let sql = self.sql(
            "UPDATE connection_activity SET established_at=?,status='connected' \
             WHERE id=? AND established_at IS NULL",
        );
        native_write!(self, Lane::Traffic, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(established_at)
                .bind(id)
                .execute(connection)
                .await?
                .rows_affected()
                == 1)
        })
    }

    /// 记录数据面确认的 Endpoint 到客户端路径，禁止覆盖首次确认结果。
    pub async fn set_activity_route_mode(&self, id: &str, route_mode: &str) -> Result<bool> {
        ensure!(
            matches!(route_mode, "endpoint_direct" | "server_relay"),
            "活动链路路径状态无效"
        );
        let sql = self.sql(
            "UPDATE connection_activity SET route_mode=? \
             WHERE id=? AND endpoint_id<>'' AND route_mode=''",
        );
        native_write!(self, Lane::Traffic, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(route_mode)
                .bind(id)
                .execute(connection)
                .await?
                .rows_affected()
                == 1)
        })
    }

    /// 按字段读取活动日志，CIDR 匹配在 Rust 中完成以保持三种数据库行为一致。
    pub async fn activity_logs(
        &self,
        filter: &ActivityFilter,
        page: i64,
        page_size: i64,
    ) -> Result<ActivityPage> {
        ensure!((1..=1000).contains(&page_size), "活动日志分页大小无效");
        let page = page.max(1);
        let mut conditions = String::new();
        enum FilterValue {
            Text(String),
            Number(i64),
        }
        let mut values: Vec<FilterValue> = Vec::new();
        for (field, value) in [
            ("id", filter.id.as_deref()),
            ("owner", filter.owner.as_deref()),
            ("mapping_path", filter.mapping_path.as_deref()),
            ("endpoint_id", filter.endpoint_id.as_deref()),
            ("route_mode", filter.route_mode.as_deref()),
            ("source_ip", filter.source_ip.as_deref()),
            ("security_action", filter.security_action.as_deref()),
            ("status", filter.status.as_deref()),
            ("security_group_id", filter.security_group_id.as_deref()),
        ] {
            if let Some(value) = value {
                if field == "route_mode" && value.is_empty() {
                    // “未上报”只针对已选择 Endpoint 但尚未完成路径协商的会话，
                    // 不把服务器入口的空值混入 Endpoint 统计。
                    conditions.push_str(" AND route_mode='' AND endpoint_id<>''");
                    continue;
                }
                conditions.push_str(" AND ");
                conditions.push_str(field);
                conditions.push_str("=?");
                values.push(FilterValue::Text(value.to_owned()));
            }
        }
        if let Some(value) = filter.from_ms {
            conditions.push_str(" AND started_at>=?");
            values.push(FilterValue::Number(value));
        }
        if let Some(value) = filter.to_ms {
            conditions.push_str(" AND started_at<?");
            values.push(FilterValue::Number(value));
        }
        let base = format!("FROM connection_activity WHERE 1=1{conditions}");
        if filter.source_cidr.is_none() {
            let count_source = format!("SELECT COUNT(*) {base}");
            let count_sql = self.adapt_sql(&count_source);
            let total: i64 = native_read!(self, pool, {
                let mut query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*count_sql));
                for value in &values {
                    query = match value {
                        FilterValue::Text(value) => query.bind(value),
                        FilterValue::Number(value) => query.bind(value),
                    };
                }
                query.fetch_one(pool).await?
            });
            let offset = (page - 1).saturating_mul(page_size);
            let page_source =
                format!("SELECT * {base} ORDER BY started_at DESC,id DESC LIMIT ? OFFSET ?");
            let page_sql = self.adapt_sql(&page_source);
            let rows = native_read!(self, pool, {
                let mut query = sqlx::query_as::<_, ActivityLog>(sqlx::AssertSqlSafe(&*page_sql));
                for value in &values {
                    query = match value {
                        FilterValue::Text(value) => query.bind(value),
                        FilterValue::Number(value) => query.bind(value),
                    };
                }
                query.bind(page_size).bind(offset).fetch_all(pool).await?
            });
            return Ok(ActivityPage {
                items: rows,
                total,
                page,
                page_size,
            });
        }
        let cidr = filter
            .source_cidr
            .as_deref()
            .expect("CIDR 分支必须带有已规范化的 CIDR");
        let offset = (page - 1).saturating_mul(page_size);
        let end = offset.saturating_add(page_size);
        let mut cursor: Option<(i64, String)> = None;
        let mut total = 0_i64;
        let mut items = Vec::with_capacity(usize::try_from(page_size).unwrap_or(1000));
        loop {
            let (cursor_clause, cursor_values) = match &cursor {
                Some((started_at, id)) => (
                    " AND (started_at<? OR (started_at=? AND id<?))",
                    Some((*started_at, id.as_str())),
                ),
                None => ("", None),
            };
            let source =
                format!("SELECT * {base}{cursor_clause} ORDER BY started_at DESC,id DESC LIMIT ?");
            let sql = self.adapt_sql(&source);
            let batch: Vec<ActivityLog> = native_read!(self, pool, {
                let mut query = sqlx::query_as::<_, ActivityLog>(sqlx::AssertSqlSafe(&*sql));
                for value in &values {
                    query = match value {
                        FilterValue::Text(value) => query.bind(value),
                        FilterValue::Number(value) => query.bind(value),
                    };
                }
                if let Some((started_at, id)) = cursor_values {
                    query = query.bind(started_at).bind(started_at).bind(id);
                }
                query.bind(CIDR_SCAN_BATCH_SIZE).fetch_all(pool).await?
            });
            if batch.is_empty() {
                break;
            }
            let exhausted = batch.len() < usize::try_from(CIDR_SCAN_BATCH_SIZE).unwrap_or(256);
            let last = batch.last().expect("活动日志批次非空");
            cursor = Some((last.started_at, last.id.clone()));
            for row in batch {
                if !cidr_contains(cidr, &row.source_ip) {
                    continue;
                }
                if total >= offset && total < end {
                    items.push(row);
                }
                total = total.saturating_add(1);
            }
            if exhausted {
                break;
            }
        }
        Ok(ActivityPage {
            items,
            total,
            page,
            page_size,
        })
    }

    /// 按编号读取单条活动日志，供详情页和安全组关联详情使用。
    pub async fn activity_log(&self, id: &str) -> Result<Option<ActivityLog>> {
        let sql = self.sql("SELECT * FROM connection_activity WHERE id=?");
        Ok(native_read!(self, pool, {
            sqlx::query_as::<_, ActivityLog>(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 删除结束时间早于截止点的活动记录，返回实际删除量。
    pub async fn clean_activity(&self, before_ms: i64) -> Result<u64> {
        let sql = self
            .sql("DELETE FROM connection_activity WHERE COALESCE(disconnected_at,started_at)<?");
        native_write!(self, Lane::Traffic, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(before_ms)
                .execute(connection)
                .await?
                .rows_affected())
        })
    }
}
