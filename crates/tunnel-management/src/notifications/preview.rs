//! 规则预览对每个选定渠道独立渲染示例，且不会创建投递。

use super::*;
use std::collections::HashSet;
use tunnel_notifications::templates::{built_in_template, render_sample};
use tunnel_storage::notifications::RulePolicy;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    event_type: String,
    severity: String,
    resource: Option<String>,
    certificate_expiry_days: Option<u32>,
    channel_ids: Vec<String>,
}

pub(super) async fn render(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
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

    let channels = state
        .db
        .notification_channels(&account.username)
        .await
        .map_err(store_error)?;
    let mut message = templates::sample(&request.event_type, "fault", None)?;
    if request.event_type == "public_domain_certificate_expiry"
        || request.certificate_expiry_days.is_some()
    {
        let policy = RulePolicy {
            certificate_expiry_days: request.certificate_expiry_days,
            ..Default::default()
        };
        policy
            .validate(&request.event_type)
            .map_err(|_| bad_request("仅域名证书告警可设置 1 至 90 天的预警期"))?;
        let days = policy.certificate_warning_days();
        let remaining = days.div_ceil(2);
        message.body = format!("证书将在 {remaining} 天后到期，已进入提前 {days} 天的预警期。");
    }
    message.severity = request.severity;
    if let Some(resource) = request.resource {
        message.resource = state
            .db
            .notification_resource_name(&account.username, &request.event_type, &resource)
            .await
            .map_err(store_error)?;
    }
    let mut previews = Vec::with_capacity(ids.len());
    for channel in channels
        .into_iter()
        .filter(|channel| ids.contains(channel.id.as_str()))
    {
        let custom = state
            .db
            .notification_template(&channel, &request.event_type, "fault")
            .await
            .map_err(store_error)?;
        let body = custom
            .map(|row| (row.title, row.body))
            .or_else(|| built_in_template(&channel.kind, &request.event_type, "fault"));
        let (title, body) = match body {
            Some((title, body)) => render_sample(&channel.kind, &title, &body, &message)
                .map_err(|_| bad_request("通知模板无法渲染该示例"))?,
            None => (message.title.clone(), message.body.clone()),
        };
        let kind = if channel.kind == "email" {
            "email"
        } else {
            "notification"
        };
        previews.push(json!({ "kind": kind, "channel_id": channel.id, "channel_name": channel.name, "title": title, "body": body }));
    }
    if previews.len() != ids.len() {
        return Err(store_error(NotificationStoreError::NotFound.into()));
    }
    Ok(Json(json!({ "previews": previews })))
}
