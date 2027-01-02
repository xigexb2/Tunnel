//! 连接活动日志的数据模型。

use serde::{Deserialize, Serialize};
use sqlx::FromRow;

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
    pub endpoint_id: String,
    pub endpoint_label: String,
    pub endpoint_path: String,
    pub route_mode: String,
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

/// 建立连接时写入的活动字段。安全组拒绝事件也使用此结构。
#[derive(Clone, Debug, Default)]
pub struct ActivityCreate {
    pub id: String,
    pub owner: String,
    pub mapping_path: String,
    pub mapping_label: String,
    pub mapping_kind: String,
    pub transport: String,
    pub public_route: String,
    pub endpoint_id: String,
    pub endpoint_label: String,
    pub endpoint_path: String,
    pub route_mode: String,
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
    pub endpoint_id: Option<String>,
    pub route_mode: Option<String>,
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
