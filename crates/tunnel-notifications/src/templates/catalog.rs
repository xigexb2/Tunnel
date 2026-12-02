//! 场景清单与两类已接通渠道的默认消息。

pub const SCENARIOS: &[(&str, &str, &str)] = &[
    (
        "device_offline",
        "客户端离线",
        "检查客户端进程、网络和网关连接。",
    ),
    (
        "certificate_expiry",
        "客户端证书即将到期",
        "检查证书有效期并安排轮换。",
    ),
    (
        "public_domain_certificate_expiry",
        "公网域名证书即将到期",
        "在域名资源中上传新的业务证书。",
    ),
    ("job_failed", "定时任务执行失败", "查看任务调度的执行结果。"),
    (
        "gateway_certificate_expiry",
        "网关证书即将到期",
        "检查网关证书并安排轮换。",
    ),
    (
        "gateway_rotation_failed",
        "网关证书轮换失败",
        "查看网关证书轮换记录。",
    ),
    (
        "database_unavailable",
        "数据库不可用",
        "检查数据库连接与存储状态。",
    ),
    (
        "mapping_apply_failed",
        "原生映射监听失败",
        "检查映射配置、目标和监听端口。",
    ),
    (
        "p2p_fallback",
        "XTCP 直连回落",
        "检查客户端和访问端的直连链路。",
    ),
    (
        "route_quota_threshold",
        "映射硬配额阈值",
        "查看映射用量与配置的限额。",
    ),
    (
        "native_target_unhealthy",
        "原生映射目标健康异常",
        "检查内网目标与健康检查结果。",
    ),
    (
        "flow_collection_delayed",
        "流量统计积压",
        "检查流量采集队列与数据库写入。",
    ),
    (
        "gateway_access_failure_rate",
        "业务工作连接失败率告警",
        "检查网关日志和目标连通性。",
    ),
    (
        "gateway_active_sessions",
        "网关活跃会话告警",
        "检查当前会话和网关容量。",
    ),
    (
        "gateway_traffic_rate",
        "网关中继速率告警",
        "检查中继吞吐和链路使用率。",
    ),
    (
        "gateway_traffic_volume",
        "网关中继流量告警",
        "查看中继流量和用量统计。",
    ),
    (
        "gateway_cpu_usage",
        "网关 CPU 使用率告警",
        "检查网关处理器使用率。",
    ),
    (
        "gateway_memory_usage",
        "网关内存使用率告警",
        "检查网关内存占用。",
    ),
    (
        "gateway_disk_usage",
        "网关数据盘使用率告警",
        "检查网关数据盘容量。",
    ),
    (
        "relay_unavailable",
        "工作中继不可用",
        "检查工作中继和网关连接。",
    ),
    ("channel_test", "通知渠道测试", ""),
];

pub fn scenario_title(event_type: &str) -> Option<&'static str> {
    SCENARIOS
        .iter()
        .find(|(event, _, _)| *event == event_type)
        .map(|(_, title, _)| *title)
}

pub fn built_in_template(kind: &str, event_type: &str, phase: &str) -> Option<(String, String)> {
    if !matches!(kind, "dingtalk" | "email" | "smtp") {
        return None;
    }
    let (_, title, action) = SCENARIOS
        .iter()
        .find(|(event, _, _)| *event == event_type)?;
    let (headline, instruction) = match phase {
        "fault" => (format!("告警 · {title}"), *action),
        "recovery" => (
            format!("恢复 · {title}"),
            "已检测到恢复，请按需核对运行状态。",
        ),
        "test" => (title.to_string(), "收到此消息表示当前渠道已接通。"),
        _ => return None,
    };
    let details = if phase == "test" {
        "{{body}}\n投递：{{delivery_id}}"
    } else {
        "资源：{{resource}}\n级别：{{severity}}\n摘要：{{body}}"
    };
    Some(if crate::is_email(kind) {
        (
            format!("[Tunnel] {headline}"),
            format!("{headline}\n\n{details}\n\n{instruction}"),
        )
    } else {
        (
            format!("Tunnel · {headline}"),
            format!("{details}\n{instruction}"),
        )
    })
}
