//! 通知场景清单与各渠道的默认模板。

use serde_json::json;

/// 支持的告警和测试场景，每项包含事件类型、显示标题和故障处置提示
pub const SCENARIOS: &[(&str, &str, &str)] = &[
    (
        "device_offline",
        "客户端离线",
        "检查客户端进程、网络和网关连接。",
    ),
    (
        "endpoint_offline",
        "Endpoint 离线",
        "检查 Endpoint 进程、网络和服务端控制连接。",
    ),
    (
        "endpoint_heartbeat_timeout",
        "Endpoint 心跳超时",
        "检查 Endpoint 心跳配置、网络时延和控制连接。",
    ),
    (
        "endpoint_certificate_expiry",
        "Endpoint 证书即将到期",
        "检查 Endpoint 证书轮换状态并安排更新。",
    ),
    (
        "endpoint_ingress_apply_failed",
        "Endpoint 入口配置应用失败",
        "检查入口端口、证书、租约及 Endpoint 能力回执。",
    ),
    (
        "endpoint_ingress_lease_expired",
        "Endpoint 入口租约已过期",
        "检查服务端下发的入口租约和 Endpoint 控制连接。",
    ),
    (
        "endpoint_waf_blocked",
        "Endpoint WAF 拦截异常",
        "检查 Endpoint WAF 规则命中情况和业务请求。",
    ),
    (
        "endpoint_security_blocked",
        "Endpoint 安全组拦截异常",
        "检查 Endpoint 安全组规则、来源地址和监听端口。",
    ),
    (
        "endpoint_direct_fallback",
        "Endpoint 直连回落到服务端中继",
        "检查 Endpoint 与 Client 的直连网络和授权租约。",
    ),
    (
        "client_cpu_usage",
        "客户端 CPU 使用率告警",
        "检查高负载进程和可用 CPU 配额。",
    ),
    (
        "client_memory_usage",
        "客户端内存使用率告警",
        "检查进程内存占用和可用内存配额。",
    ),
    (
        "client_disk_usage",
        "客户端磁盘使用率告警",
        "检查客户端工作目录所在磁盘的剩余空间。",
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
        "映射用量已达阈值",
        "查看映射用量与配置的限额。",
    ),
    (
        "native_target_unhealthy",
        "原生映射目标不可用",
        "检查内网目标与健康检查结果。",
    ),
    (
        "public_target_unhealthy",
        "业务路由目标健康异常",
        "检查目标服务、端口和探测响应。",
    ),
    (
        "flow_collection_delayed",
        "流量统计积压",
        "检查流量采集队列与数据库写入。",
    ),
    (
        "gateway_access_failure_rate",
        "工作连接失败率过高",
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

/// 按已登记的事件类型读取场景标题
pub fn scenario_title(event_type: &str) -> Option<&'static str> {
    SCENARIOS
        .iter()
        .find(|(event, _, _)| *event == event_type)
        .map(|(_, title, _)| *title)
}

/// 预览中的标题变量与默认模板共用阶段文案，场景名称仍用于列表分组。
pub fn phase_title(event: &str, phase: &str) -> Option<&'static str> {
    let title = scenario_title(event)?;
    match (event, phase) {
        ("channel_test", "test") => Some(title),
        ("channel_test", _) => None,
        (_, "fault") => Some(title),
        (_, "recovery") => Some(recovered(event)),
        _ => None,
    }
}

/// 证书移除或映射停用也会解除告警，不能据此宣称资源已经恢复可用。
fn recovered(event: &str) -> &'static str {
    match event {
        "device_offline" => "客户端已重新上线",
        "endpoint_offline" => "Endpoint 已重新上线",
        "endpoint_heartbeat_timeout" => "Endpoint 心跳已恢复",
        "endpoint_certificate_expiry" => "Endpoint 证书有效期已恢复",
        "endpoint_ingress_apply_failed" => "Endpoint 入口配置已恢复",
        "endpoint_ingress_lease_expired" => "Endpoint 入口租约已更新",
        "endpoint_waf_blocked" => "Endpoint WAF 拦截已恢复",
        "endpoint_security_blocked" => "Endpoint 安全组拦截已恢复",
        "endpoint_direct_fallback" => "Endpoint 已恢复直连 Client",
        "client_cpu_usage" => "客户端 CPU 使用率已恢复正常",
        "client_memory_usage" => "客户端内存使用率已恢复正常",
        "client_disk_usage" => "客户端磁盘使用率已恢复正常",
        "certificate_expiry" => "客户端证书有效期已恢复",
        "public_domain_certificate_expiry" => "域名证书到期告警已解除",
        "job_failed" => "定时任务已恢复",
        "gateway_certificate_expiry" => "网关证书有效期已恢复",
        "gateway_rotation_failed" => "网关证书轮换已恢复",
        "database_unavailable" => "数据库连接已恢复",
        "mapping_apply_failed" => "映射监听告警已解除",
        "p2p_fallback" => "XTCP 回落告警已解除",
        "route_quota_threshold" => "映射配额告警已解除",
        "native_target_unhealthy" => "映射目标健康告警已解除",
        "public_target_unhealthy" => "业务路由目标健康告警已解除",
        "flow_collection_delayed" => "流量统计已恢复",
        "gateway_access_failure_rate" => "工作连接失败率已回落",
        "gateway_active_sessions" => "活跃会话数已恢复正常",
        "gateway_traffic_rate" => "中继速率已恢复正常",
        "gateway_traffic_volume" => "中继流量已恢复正常",
        "gateway_cpu_usage" => "CPU 使用率已恢复正常",
        "gateway_memory_usage" => "内存使用率已恢复正常",
        "gateway_disk_usage" => "数据盘使用率已恢复正常",
        "relay_unavailable" => "工作中继已恢复",
        _ => "运行状态已恢复",
    }
}

/// 为不同渠道生成适配其原生能力的默认模板，内容始终可在编辑器中修改。
pub fn built_in_template(kind: &str, event_type: &str, phase: &str) -> Option<(String, String)> {
    let headline = phase_title(event_type, phase)?;
    // 域名证书的实际状态可为临期、过期、续签恢复或移除，标题随本次观测变化。
    let headline = if event_type == "public_domain_certificate_expiry" {
        "{{title}}"
    } else {
        headline
    };
    let (instruction, label, icon, color) = match phase {
        "test" => ("", "测试", "🔵", "comment"),
        "fault" => {
            let (_, _, action) = SCENARIOS
                .iter()
                .find(|(event, _, _)| *event == event_type)?;
            (
                *action,
                "{{severity_label}}",
                "{{severity_icon}}",
                "warning",
            )
        }
        "recovery" => ("", "已解除", "🟢", "info"),
        _ => return None,
    };
    let subject = format!("{headline} · {{{{resource}}}}");
    let action = if instruction.is_empty() {
        String::new()
    } else {
        format!("\n\n> **处理建议**  {instruction}")
    };
    Some(match kind {
        // 钉钉标题用于推送横幅，群内消息必须在正文提供独立标题。
        "dingtalk" => (
            subject,
            format!("### {icon} {headline}\n\n**{{{{resource}}}}**\n\n{{{{body}}}}{action}"),
        ),
        // 企业微信只使用客户端原生的固定色值，业务变量不能改变标签。
        "wecom" => (
            subject,
            format!("<font color=\"{color}\">{label}</font>　{{{{body}}}}{action}"),
        ),
        // 飞书将阶段色绘制在交互卡片标题，正文只保留摘要与处置动作。
        "feishu" => (subject, format!("{{{{body}}}}{action}")),
        "email" => (format!("[Tunnel] {subject}"), html(headline, instruction)),
        "webhook" => (
            subject,
            json!({
                "title": headline,
                "body": "{{body}}",
                "resource": "{{resource}}",
                "event_type": "{{event_type}}",
                "severity": "{{severity}}",
                "phase": phase,
                "instruction": instruction,
            })
            .to_string(),
        ),
        _ => return None,
    })
}

fn html(headline: &str, instruction: &str) -> String {
    let mut content = format!(
        "<h2>{headline}</h2>\n<p><strong>{{{{resource}}}}</strong></p>\n<p>{{{{body}}}}</p>"
    );
    if !instruction.is_empty() {
        content.push_str(&format!(
            "\n<blockquote><b>处理建议</b><br>{instruction}</blockquote>"
        ));
    }
    content
}
