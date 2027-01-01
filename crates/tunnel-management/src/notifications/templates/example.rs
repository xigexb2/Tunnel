//! 仅为模板渲染提供示例摘要，使用固定观测值，不读取生产环境或触发告警。

/// 故障与恢复共用一组示例参数，便于比较两条消息。
pub(super) fn description(event: &str, phase: &str) -> &'static str {
    let (fault, recovery) = match event {
        "channel_test" => return "这是一条用于核对通知格式和接收效果的测试消息。",
        "device_offline" => (
            "已连续 3 分钟未收到客户端心跳。",
            "已重新收到客户端心跳，连接正常。",
        ),
        "endpoint_offline" => (
            "已连续 3 分钟未收到 Endpoint 控制心跳。",
            "已重新收到 Endpoint 控制心跳，连接正常。",
        ),
        "endpoint_heartbeat_timeout" => (
            "Endpoint 连续多个心跳周期未确认。",
            "Endpoint 心跳确认已恢复。",
        ),
        "endpoint_certificate_expiry" => (
            "Endpoint 证书将在 3 小时后到期。",
            "Endpoint 已使用新证书连接。",
        ),
        "endpoint_ingress_apply_failed" => (
            "Endpoint 未能应用服务端下发的入口配置，监听保持关闭。",
            "Endpoint 已成功应用最新入口配置。",
        ),
        "endpoint_ingress_lease_expired" => (
            "Endpoint 入口租约已到期，相关监听已撤销。",
            "Endpoint 已获得有效入口租约并恢复监听。",
        ),
        "endpoint_waf_blocked" => (
            "Endpoint WAF 在观察窗口内拦截请求次数异常升高。",
            "Endpoint WAF 拦截量已恢复到正常范围。",
        ),
        "endpoint_security_blocked" => (
            "Endpoint 安全组在观察窗口内拦截请求次数异常升高。",
            "Endpoint 安全组拦截量已恢复到正常范围。",
        ),
        "endpoint_direct_fallback" => (
            "Endpoint 到 Client 的直连失败，业务已切换到服务端中继。",
            "Endpoint 已重新建立到 Client 的直连。",
        ),
        "client_cpu_usage" => (
            "近 60 秒内 4 次采样，主机 CPU 平均使用率为 92%，触发阈值为 85%。",
            "近 60 秒内 4 次采样，主机 CPU 平均使用率已降至 42%。",
        ),
        "client_memory_usage" => (
            "近 60 秒内 4 次采样，容器内存平均使用率为 95%，触发阈值为 85%。",
            "近 60 秒内 4 次采样，容器内存平均使用率已降至 62%。",
        ),
        "client_disk_usage" => (
            "近 60 秒内 4 次采样，工作目录所在磁盘平均使用率为 91%，触发阈值为 85%。",
            "近 60 秒内 4 次采样，工作目录所在磁盘平均使用率已降至 71%。",
        ),
        "certificate_expiry" => ("客户端证书将在 3 小时后到期。", "客户端已使用新证书连接。"),
        "public_domain_certificate_expiry" => (
            "证书将在 7 天后到期，已进入提前 14 天的预警期。",
            "证书剩余有效期为 89 天，已超过 14 天的预警期。",
        ),
        "job_failed" => ("最近一次定时任务执行失败。", "最近一次定时任务已成功完成。"),
        "gateway_certificate_expiry" => ("网关证书将在 3 小时后到期。", "网关证书已更新。"),
        "gateway_rotation_failed" => (
            "网关无法载入新证书，当前证书仍在使用。",
            "新证书已通过校验并生效。",
        ),
        "database_unavailable" => ("网关暂时无法连接数据库。", "数据库连接与读写已恢复。"),
        "mapping_apply_failed" => ("监听端口已被其他程序占用。", "原生映射已成功绑定监听端口。"),
        "p2p_fallback" => (
            "客户端未能建立直连，业务已切换到中继。",
            "客户端已重新建立直连。",
        ),
        "route_quota_threshold" => (
            "本月已使用 92% 的流量配额。",
            "配额调整后，当前用量占比为 46%。",
        ),
        "native_target_unhealthy" => (
            "TCP 入口 · TCP 探测 192.0.2.10:3306 耗时 3000 ms，连接超时，连续失败 3 次。",
            "TCP 入口 · TCP 探测 192.0.2.10:3306 耗时 8 ms，已通过。",
        ),
        "public_target_unhealthy" => (
            "HTTPS 入口 · HTTP 探测 192.0.2.20:8080 返回 HTTP 503，耗时 320 ms，连续失败 3 次。",
            "HTTPS 入口 · HTTP 探测 192.0.2.20:8080 返回 HTTP 200，耗时 19 ms，已通过。",
        ),
        "flow_collection_delayed" => ("流量统计已积压 5 分钟。", "流量统计队列已处理完毕。"),
        "gateway_access_failure_rate" => (
            "近 5 分钟工作连接失败率为 12%。",
            "工作连接失败率已降至 1%。",
        ),
        "gateway_active_sessions" => ("当前活跃会话数达到 1,200。", "活跃会话数已回落到 600。"),
        "gateway_traffic_rate" => (
            "近 5 分钟平均中继速率为 920 Mbps。",
            "平均中继速率已降至 320 Mbps。",
        ),
        "gateway_traffic_volume" => (
            "近 5 分钟中继流量达到 8 GB。",
            "近 5 分钟中继流量已回落到 2 GB。",
        ),
        "gateway_cpu_usage" => (
            "CPU 使用率持续 5 分钟高于 90%。",
            "CPU 使用率已回落到 42%。",
        ),
        "gateway_memory_usage" => ("内存使用率达到 94%。", "内存使用率已回落到 62%。"),
        "gateway_disk_usage" => (
            "数据盘剩余可用空间低于 10%。",
            "数据盘剩余可用空间已恢复到 35%。",
        ),
        "relay_unavailable" => ("当前无法建立工作中继连接。", "工作中继已恢复接入。"),
        _ => ("检测到运行异常。", "运行状态已恢复。"),
    };
    if phase == "recovery" { recovery } else { fault }
}
