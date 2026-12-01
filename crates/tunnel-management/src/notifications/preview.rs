//! 规则预览只用示例摘要渲染已加载模板，不创建投递记录。

use super::*;
use std::collections::HashSet;
use tunnel_notifications::NotificationTemplates;
use tunnel_storage::notifications::NotificationMessage;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    event_type: String,
    severity: String,
    resource: Option<String>,
    channel_ids: Vec<String>,
}

pub(super) async fn render(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    templates: Option<Extension<Option<Arc<NotificationTemplates>>>>,
    Json(request): Json<Request>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if !matches!(request.severity.as_str(), "info" | "warning" | "critical") {
        return Err(bad_request("告警级别无效"));
    }
    let ids: HashSet<_> = request.channel_ids.iter().map(String::as_str).collect();
    if !(1..=8).contains(&ids.len()) || ids.len() != request.channel_ids.len() {
        return Err(bad_request("请选择一至八个不同的投递渠道"));
    }
    for id in &ids {
        validate_id(id)?;
    }
    rules::validate_scope(
        &state,
        &account,
        &request.event_type,
        request.resource.as_deref(),
    )
    .await?;
    let templates = templates
        .and_then(|Extension(value)| value)
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "通知模板不可用"))?;
    let channels = state
        .db
        .notification_channels(&account.username)
        .await
        .map_err(store_error)?;
    let mut notification = false;
    let mut email = false;
    let mut matched = 0;
    for channel in channels {
        if ids.contains(channel.id.as_str()) {
            matched += 1;
            if matches!(channel.kind.as_str(), "email" | "smtp") {
                email = true;
            } else {
                notification = true;
            }
        }
    }
    if matched != ids.len() {
        return Err(store_error(NotificationStoreError::NotFound.into()));
    }
    let title = sample_title(&request.event_type);
    let message = NotificationMessage {
        title: title.into(),
        body: format!("示例资源触发「{title}」告警。"),
        resource: request.resource.unwrap_or_else(|| "示例资源".into()),
        event_type: request.event_type,
        severity: request.severity,
    };
    let mut previews = Vec::with_capacity(2);
    for (show, kind) in [(notification, "notification"), (email, "email")] {
        if show {
            let (title, body) = templates
                .preview(kind, &message)
                .map_err(|_| bad_request("通知模板无法渲染该示例"))?;
            previews.push(json!({ "kind": kind, "title": title, "body": body }));
        }
    }
    Ok(Json(json!({ "previews": previews })))
}

fn sample_title(event: &str) -> &'static str {
    match event {
        "device_offline" => "客户端离线",
        "certificate_expiry" => "客户端证书即将到期",
        "job_failed" => "定时任务执行失败",
        "gateway_certificate_expiry" => "网关证书即将到期",
        "gateway_rotation_failed" => "网关证书轮换失败",
        "database_unavailable" => "数据库不可用",
        "mapping_apply_failed" => "原生映射未能发布监听",
        "p2p_fallback" => "XTCP 直连回落",
        "route_quota_threshold" => "映射硬配额即将耗尽",
        "native_target_unhealthy" => "原生映射目标健康异常",
        "flow_collection_delayed" => "流量统计积压",
        "gateway_access_failure_rate" => "业务工作连接失败率告警",
        "gateway_active_sessions" => "网关活跃会话数量告警",
        "gateway_traffic_rate" => "网关中继速率告警",
        "gateway_traffic_volume" => "网关中继流量告警",
        "gateway_cpu_usage" => "网关 CPU 使用率告警",
        "gateway_memory_usage" => "网关内存使用率告警",
        "gateway_disk_usage" => "网关数据盘使用率告警",
        "relay_unavailable" => "工作中继不可用",
        _ => "告警",
    }
}
