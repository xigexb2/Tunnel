//! 连接活动日志的持久化模型、筛选查询和保留期清理。

use crate::Database;
use crate::repository::{native_read, native_write};
use crate::write_queue::Lane;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
mod activity_cidr;
use activity_cidr::cidr_contains;

/// 活动日志保留设置存放的运行状态命名空间和键。
pub const ACTIVITY_SETTINGS_NAMESPACE: &str = "activity";
pub const ACTIVITY_RETENTION_KEY: &str = "retention_days";
pub const DEFAULT_ACTIVITY_RETENTION_DAYS: u16 = 30;
pub const MIN_ACTIVITY_RETENTION_DAYS: u16 = 1;
pub const MAX_ACTIVITY_RETENTION_DAYS: u16 = 3650;

/// 一条连接活动的完整记录。时间统一使用 Unix 毫秒。
#[derive(Clone, Debug, Deserialize, Serialize, FromRow)]
pub struct ActivityLog {
    pub id: String,
    pub owner: String,
    pub mapping_path: String,
    pub mapping_label: String,
    pub mapping_kind: String,
    pub transport: String,
    pub public_route: String,
    pub provider: String,
    pub provider_label: String,
    pub visitor: String,
    pub visitor_label: String,
    pub target: String,
    pub source_ip: String,
    pub source_port: i64,
    pub source_address: String,
    pub ip_country: String,
    pub ip_region: String,
    pub ip_isp: String,
    pub ip_asn: String,
    pub security_group_id: String,
    pub security_group_name: String,
    pub security_action: String,
    pub security_rule_index: i64,
    pub security_rule_cidr: String,
    pub security_rule_action: String,
    pub security_protocol: String,
    pub security_port_start: i64,
    pub security_port_end: i64,
    pub started_at: i64,
    pub established_at: Option<i64>,
    pub disconnected_at: Option<i64>,
    pub duration_ms: i64,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub datagrams_up: i64,
    pub datagrams_down: i64,
    pub status: String,
    pub close_reason: String,
}

/// 建立连接时写入的活动字段。安全组拒绝事件也使用此结构，建立时间可为空。
#[derive(Clone, Debug, Default)]
pub struct ActivityCreate {
    pub id: String,
    pub owner: String,
    pub mapping_path: String,
    pub mapping_label: String,
    pub mapping_kind: String,
    pub transport: String,
    pub public_route: String,
    pub provider: String,
    pub provider_label: String,
    pub visitor: String,
    pub visitor_label: String,
    pub target: String,
    pub source_ip: String,
    pub source_port: i64,
    pub source_address: String,
    pub ip_country: String,
    pub ip_region: String,
    pub ip_isp: String,
    pub ip_asn: String,
    pub security_group_id: String,
    pub security_group_name: String,
    pub security_action: String,
    pub security_rule_index: i64,
    pub security_rule_cidr: String,
    pub security_rule_action: String,
    pub security_protocol: String,
    pub security_port_start: i64,
    pub security_port_end: i64,
    pub started_at: i64,
    pub established_at: Option<i64>,
    pub status: String,
}

/// 连接结束时追加的运行统计和结束原因。
#[derive(Clone, Copy, Debug, Default)]
pub struct ActivityFinish {
    pub established_at: Option<i64>,
    pub disconnected_at: i64,
    pub duration_ms: i64,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub datagrams_up: i64,
    pub datagrams_down: i64,
}

/// 活动日志列表筛选条件。CIDR 由服务端使用标准 IP 解析后匹配。
#[derive(Clone, Debug, Default)]
pub struct ActivityFilter {
    pub id: Option<String>,
    pub owner: Option<String>,
    pub mapping_path: Option<String>,
    pub source_ip: Option<String>,
    pub source_cidr: Option<String>,
    pub security_action: Option<String>,
    pub status: Option<String>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub security_group_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActivityPage {
    pub items: Vec<ActivityLog>,
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS connection_activity (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL,
    mapping_path VARCHAR(128) NOT NULL, mapping_label VARCHAR(120) NOT NULL,
    mapping_kind VARCHAR(16) NOT NULL, transport VARCHAR(16) NOT NULL,
    public_route VARCHAR(160) NOT NULL, provider VARCHAR(36) NOT NULL,
    provider_label VARCHAR(120) NOT NULL, visitor VARCHAR(36) NOT NULL,
    visitor_label VARCHAR(120) NOT NULL, target VARCHAR(160) NOT NULL,
    source_ip VARCHAR(80) NOT NULL, source_port BIGINT NOT NULL,
    source_address VARCHAR(120) NOT NULL, ip_country VARCHAR(80) NOT NULL,
    ip_region VARCHAR(120) NOT NULL, ip_isp VARCHAR(160) NOT NULL,
    ip_asn VARCHAR(80) NOT NULL, security_group_id VARCHAR(36) NOT NULL,
    security_group_name VARCHAR(120) NOT NULL, security_action VARCHAR(16) NOT NULL,
    security_rule_index BIGINT NOT NULL, security_rule_cidr VARCHAR(80) NOT NULL,
    security_rule_action VARCHAR(16) NOT NULL, security_protocol VARCHAR(16) NOT NULL,
    security_port_start BIGINT NOT NULL, security_port_end BIGINT NOT NULL,
    started_at BIGINT NOT NULL, established_at BIGINT, disconnected_at BIGINT,
    duration_ms BIGINT NOT NULL, bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    datagrams_up BIGINT NOT NULL, datagrams_down BIGINT NOT NULL,
    status VARCHAR(16) NOT NULL, close_reason VARCHAR(160) NOT NULL
);
"#;

pub(crate) const INDEXES: &str = "
CREATE INDEX connection_activity_time ON connection_activity(started_at,id);
CREATE INDEX connection_activity_source_time ON connection_activity(source_ip,started_at,id);
CREATE INDEX connection_activity_security_time ON connection_activity(security_group_id,started_at,id);
CREATE INDEX connection_activity_mapping_time ON connection_activity(owner,mapping_path,started_at,id);
";

impl Database {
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
        let sql = self.sql("INSERT INTO connection_activity
            (id,owner,mapping_path,mapping_label,mapping_kind,transport,public_route,provider,provider_label,visitor,visitor_label,target,source_ip,source_port,source_address,ip_country,ip_region,ip_isp,ip_asn,security_group_id,security_group_name,security_action,security_rule_index,security_rule_cidr,security_rule_action,security_protocol,security_port_start,security_port_end,started_at,established_at,disconnected_at,duration_ms,bytes_up,bytes_down,datagrams_up,datagrams_down,status,close_reason)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, ?,NULL,0,0,0,0,0,?,?)");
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

    /// 按字段读取活动日志，CIDR 匹配在 Rust 中完成以保持三种数据库行为一致。
    pub async fn activity_logs(
        &self,
        filter: &ActivityFilter,
        page: i64,
        page_size: i64,
    ) -> Result<ActivityPage> {
        ensure!((1..=1000).contains(&page_size), "活动日志分页大小无效");
        let page = page.max(1);
        let mut sql = String::from("SELECT * FROM connection_activity WHERE 1=1");
        enum FilterValue {
            Text(String),
            Number(i64),
        }
        let mut values: Vec<FilterValue> = Vec::new();
        for (field, value) in [
            ("id", filter.id.as_deref()),
            ("owner", filter.owner.as_deref()),
            ("mapping_path", filter.mapping_path.as_deref()),
            ("source_ip", filter.source_ip.as_deref()),
            ("security_action", filter.security_action.as_deref()),
            ("status", filter.status.as_deref()),
            ("security_group_id", filter.security_group_id.as_deref()),
        ] {
            if let Some(value) = value {
                sql.push_str(" AND ");
                sql.push_str(field);
                sql.push_str("=?");
                values.push(FilterValue::Text(value.to_owned()));
            }
        }
        if let Some(value) = filter.from_ms {
            sql.push_str(" AND started_at>=?");
            values.push(FilterValue::Number(value));
        }
        if let Some(value) = filter.to_ms {
            sql.push_str(" AND started_at<?");
            values.push(FilterValue::Number(value));
        }
        sql.push_str(" ORDER BY started_at DESC,id DESC");
        let sql = self.adapt_sql(&sql);
        let rows: Vec<ActivityLog> = native_read!(self, pool, {
            let mut query = sqlx::query_as::<_, ActivityLog>(sqlx::AssertSqlSafe(&*sql));
            for value in &values {
                query = match value {
                    FilterValue::Text(value) => query.bind(value),
                    FilterValue::Number(value) => query.bind(value),
                };
            }
            query.fetch_all(pool).await?
        });
        let rows = rows
            .into_iter()
            .filter(|row| {
                filter
                    .source_cidr
                    .as_deref()
                    .is_none_or(|cidr| cidr_contains(cidr, &row.source_ip))
            })
            .collect::<Vec<_>>();
        let total = i64::try_from(rows.len()).unwrap_or(i64::MAX);
        let start = usize::try_from((page - 1).saturating_mul(page_size)).unwrap_or(usize::MAX);
        let items = rows
            .into_iter()
            .skip(start)
            .take(usize::try_from(page_size).unwrap_or(1000))
            .collect();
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
