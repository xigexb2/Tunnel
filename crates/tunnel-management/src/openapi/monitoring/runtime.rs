//! 实例资源、管理请求和中继吞吐的查询契约。

use super::{Access, nullable, object, parameter, reference};
use serde_json::{Value, json};

pub(crate) fn register(document: &mut Value) {
    let minutes = parameter(
        "minutes",
        "query",
        false,
        json!({"type":"integer","minimum":1,"maximum":1440,"default":60}),
    );
    let schemas = &mut document["components"]["schemas"];
    let count = json!({"type":"integer","minimum":0});
    let at = json!({"type":"integer","format":"int64"});
    let rate = nullable("number");
    let amount = nullable("integer");
    let point = object(
        &["at_ms", "requests", "client_errors", "server_errors"],
        json!({"at_ms":at,"requests":count,"client_errors":count,"server_errors":count}),
    );
    let relay = object(
        &[
            "at_ms",
            "upload_bytes_per_second",
            "download_bytes_per_second",
        ],
        json!({"at_ms":at,"upload_bytes_per_second":rate,"download_bytes_per_second":rate}),
    );
    let histogram = object(
        &["upper_ms", "count"],
        json!({"upper_ms":amount,"count":count}),
    );
    let status = object(
        &["status", "count"],
        json!({"status":{"type":"integer","minimum":400,"maximum":599},"count":count}),
    );
    schemas["MonitorRequests"] = object(
        &[
            "total",
            "success",
            "client_errors",
            "server_errors",
            "avg_ms",
            "peak_ms",
            "p50_ms",
            "p95_ms",
            "p99_ms",
            "histogram",
            "statuses",
            "trend",
            "bucket_seconds",
        ],
        json!({
            "total":count,"success":count,"client_errors":count,"server_errors":count,
            "avg_ms":rate,"peak_ms":rate,"p50_ms":rate,"p95_ms":rate,"p99_ms":rate,
            "histogram":{"type":"array","items":histogram},
            "statuses":{"type":"array","items":status},
            "trend":{"type":"array","items":point},"bucket_seconds":count
        }),
    );
    schemas["MonitorResources"] = object(
        &[
            "cpu_percent",
            "memory_used_bytes",
            "memory_total_bytes",
            "process_cpu_percent",
            "process_memory_bytes",
        ],
        json!({
            "cpu_percent":rate,"memory_used_bytes":amount,"memory_total_bytes":amount,
            "process_cpu_percent":rate,"process_memory_bytes":amount
        }),
    );
    schemas["MonitorGateway"] = object(
        &[
            "online_devices",
            "online_providers",
            "active_sessions",
            "active_udp_sessions",
            "pending_work",
            "observed_routes",
            "upload_bytes",
            "download_bytes",
            "endpoint_total",
            "endpoint_online",
            "endpoint_offline",
            "endpoint_disabled",
            "endpoint_upload_bytes",
            "endpoint_download_bytes",
            "endpoint_traffic_available",
        ],
        json!({
            "online_devices":count,"online_providers":count,"active_sessions":count,
            "active_udp_sessions":count,"pending_work":count,"observed_routes":count,
            "upload_bytes":reference("Decimal"),"download_bytes":reference("Decimal"),
            "endpoint_total":count,"endpoint_online":count,"endpoint_offline":count,
            "endpoint_disabled":count,"endpoint_upload_bytes":reference("Decimal"),
            "endpoint_download_bytes":reference("Decimal"),"endpoint_traffic_available":{"type":"boolean"}
        }),
    );
    schemas["MonitorThroughput"] = object(
        &[
            "upload_bytes_per_second",
            "download_bytes_per_second",
            "trend",
            "bucket_seconds",
        ],
        json!({
            "upload_bytes_per_second":rate,"download_bytes_per_second":rate,
            "trend":{"type":"array","items":relay},"bucket_seconds":count
        }),
    );
    schemas["MonitorRuntime"] = object(
        &[
            "sampled_at_ms",
            "uptime_seconds",
            "health",
            "database_ready",
            "resources",
            "gateway",
            "requests",
            "throughput",
        ],
        json!({
            "sampled_at_ms":at,"uptime_seconds":count,
            "health":{"type":"string","enum":["ready","degraded"]},"database_ready":{"type":"boolean"},
            "resources":reference("MonitorResources"),"gateway":reference("MonitorGateway"),
            "requests":reference("MonitorRequests"),"throughput":reference("MonitorThroughput")
        }),
    );
    let mut operation = Access::MaintenanceRead.operation(
        "monitorRuntime",
        "读取当前网关实例的运维监控",
        &[minutes],
        None,
        reference("MonitorRuntime"),
    );
    operation["description"] = json!(
        "仅限具有运维监控权限的管理会话。采样保留于当前实例内存，最多 24 小时。管理 API 耗时统计排除运维查询和事件流，百分位为直方图区间估计值。"
    );
    document["paths"]["/monitoring/runtime"]["get"] = operation;
}
