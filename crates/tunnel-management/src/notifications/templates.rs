//! 管理各渠道的场景模板，预览使用与投递相同的渲染规则。

use super::*;
use tunnel_notifications::templates::{self, CHANNEL_KINDS, SCENARIOS, TITLE_BYTES, VARIABLES};
use tunnel_storage::notifications::{ChannelTemplate, NotificationChannel, NotificationMessage};

mod example;

type ScenarioPath = Path<(String, String, String)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreviewInput {
    title: String,
    body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SaveInput {
    title: String,
    body: String,
    revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResetInput {
    revision: String,
}

/// 内置模板只读取模板库，预览无需真实渠道、凭据或投递队列。
pub(super) async fn kinds(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Read).await?;
    let kinds: Vec<_> = CHANNEL_KINDS
        .iter()
        .map(|&kind| {
            let name = match kind {
                "email" => "电子邮件",
                "dingtalk" => "钉钉",
                "wecom" => "企业微信",
                "feishu" => "飞书",
                "webhook" => "Webhook",
                _ => kind,
            };
            json!({"kind":kind, "name":name, "format":templates::body_format(kind)})
        })
        .collect();
    Ok(Json(json!({"kinds": kinds})))
}

fn check_kind(kind: &str) -> Result<(), ApiError> {
    if !CHANNEL_KINDS.contains(&kind) {
        return Err(bad_request("不支持的通知渠道类型"));
    }
    Ok(())
}

pub(super) async fn defaults(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(kind): Path<String>,
) -> Api {
    auth(&state, &headers, Permission::Read).await?;
    check_kind(&kind)?;
    Ok(catalog(&kind, &[]))
}

pub(super) async fn preview_default(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((kind, event, phase)): ScenarioPath,
    Json(input): Json<PreviewInput>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Read).await?;
    check_kind(&kind)?;
    render(&kind, &event, &phase, input, None)
}

pub(super) async fn list(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let channel = owned(&state, &headers, &id).await?;
    let configured = state
        .db
        .notification_templates(&channel)
        .await
        .map_err(store_error)?;
    Ok(catalog(&channel.kind, &configured))
}

fn catalog(kind: &str, configured: &[ChannelTemplate]) -> Json<Value> {
    let items: Vec<_> = SCENARIOS
        .iter()
        .flat_map(|(event, _, _)| {
            phases(event).iter().map(|phase| {
                let custom = configured
                    .iter()
                    .find(|row| row.event_type == *event && row.phase == *phase);
                summary(kind, event, phase, custom)
            })
        })
        .collect();
    let variables: Vec<_> = VARIABLES
        .iter()
        .map(|(name, label)| json!({ "name": name, "label": label }))
        .collect();
    Json(json!({
        "kind": kind, "format": templates::body_format(kind), "items": items, "variables": variables,
        "limits": {"title_bytes": TITLE_BYTES, "body_bytes": templates::body_bytes(kind)}
    }))
}

pub(super) async fn save(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((id, event, phase)): ScenarioPath,
    Json(input): Json<SaveInput>,
) -> Api {
    write_guard(&headers)?;
    let channel = owned(&state, &headers, &id).await?;
    let sample = sample(&event, &phase, Some(&channel.name))?;
    if let Some(revision) = &input.revision {
        validate_id(revision)?;
    }
    templates::render_sample(&channel.kind, &input.title, &input.body, &sample)
        .map_err(render_error)?;
    let saved = state
        .db
        .save_notification_template(
            &channel,
            &event,
            &phase,
            input.revision.as_deref(),
            Some((&input.title, &input.body)),
        )
        .await
        .map_err(store_error)?;
    Ok(Json(summary(&channel.kind, &event, &phase, saved.as_ref())))
}

pub(super) async fn reset(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((id, event, phase)): ScenarioPath,
    Query(input): Query<ResetInput>,
) -> Api {
    write_guard(&headers)?;
    let channel = owned(&state, &headers, &id).await?;
    let _ = sample(&event, &phase, Some(&channel.name))?;
    validate_id(&input.revision)?;
    state
        .db
        .save_notification_template(&channel, &event, &phase, Some(&input.revision), None)
        .await
        .map_err(store_error)?;
    Ok(Json(summary(&channel.kind, &event, &phase, None)))
}

pub(super) async fn preview(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((id, event, phase)): ScenarioPath,
    Json(input): Json<PreviewInput>,
) -> Api {
    write_guard(&headers)?;
    let channel = owned(&state, &headers, &id).await?;
    render(&channel.kind, &event, &phase, input, Some(&channel.name))
}

fn render(
    kind: &str,
    event: &str,
    phase: &str,
    input: PreviewInput,
    channel_name: Option<&str>,
) -> Api {
    let sample = sample(event, phase, channel_name)?;
    let (title, body) =
        templates::render_sample(kind, &input.title, &input.body, &sample).map_err(render_error)?;
    Ok(Json(
        json!({ "title": title, "body": body, "format": templates::body_format(kind) }),
    ))
}

async fn owned(
    state: &State,
    headers: &HeaderMap,
    id: &str,
) -> Result<NotificationChannel, ApiError> {
    let account = auth(state, headers, Permission::Configure).await?;
    validate_id(id)?;
    state
        .db
        .notification_channel(&account.username, id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| store_error(NotificationStoreError::NotFound.into()))
}

fn phases(event_type: &str) -> &'static [&'static str] {
    if event_type == "channel_test" {
        &["test"]
    } else {
        &["fault", "recovery"]
    }
}

pub(super) fn sample(
    event_type: &str,
    phase: &str,
    channel_name: Option<&str>,
) -> Result<NotificationMessage, ApiError> {
    let title = templates::phase_title(event_type, phase)
        .ok_or_else(|| bad_request("通知场景或阶段无效"))?;
    let resource = match event_type {
        "device_offline"
        | "certificate_expiry"
        | "client_cpu_usage"
        | "client_memory_usage"
        | "client_disk_usage" => "上海分公司客户端",
        "endpoint_offline"
        | "endpoint_heartbeat_timeout"
        | "endpoint_certificate_expiry"
        | "endpoint_ingress_apply_failed"
        | "endpoint_ingress_lease_expired"
        | "endpoint_waf_blocked"
        | "endpoint_security_blocked"
        | "endpoint_direct_fallback" => "华东 Endpoint",
        "public_domain_certificate_expiry" => "portal.example.com",
        "mapping_apply_failed" | "route_quota_threshold" | "native_target_unhealthy" => {
            "仓库管理系统"
        }
        "public_target_unhealthy" => "业务门户",
        "p2p_fallback" => "分公司文件共享",
        "job_failed" => "归集历史流量",
        "database_unavailable" => "服务端数据库",
        "flow_collection_delayed" => "流量统计",
        "gateway_certificate_expiry" | "gateway_rotation_failed" => "网关证书",
        "channel_test" => channel_name.unwrap_or("示例通知渠道"),
        _ => "隧道网关",
    };
    let body = example::description(event_type, phase);
    let severity = if phase == "test" { "info" } else { "warning" };
    Ok(NotificationMessage {
        title: title.into(),
        body: body.into(),
        resource: resource.into(),
        event_type: event_type.into(),
        severity: severity.into(),
        phase: phase.into(),
    })
}

fn summary(kind: &str, event: &str, phase: &str, custom: Option<&ChannelTemplate>) -> Value {
    let built_in = templates::built_in_template(kind, event, phase);
    let default_content = built_in
        .as_ref()
        .map(|(title, body)| json!({ "title": title, "body": body }));
    let (title, body) = match custom {
        Some(row) => (row.title.as_str(), row.body.as_str()),
        None => built_in
            .as_ref()
            .map_or_else(|| ("", ""), |(title, body)| (title.as_str(), body.as_str())),
    };
    json!({
        "event_type": event, "event_name": templates::scenario_title(event), "phase": phase, "title": title, "body": body, "customized": custom.is_some(),
        "built_in": built_in.is_some(), "default_content": default_content, "revision": custom.map(|row| &row.revision)
    })
}

fn render_error(reason: anyhow::Error) -> ApiError {
    let message = match reason.to_string().as_str() {
        "模板标题不能为空" => "模板标题不能为空",
        "模板已超过长度限制" => "模板已超过长度限制",
        "模板标题须为单行纯文本" => "模板标题须为单行纯文本",
        "模板正文包含不支持的字符" => "模板正文包含不支持的字符",
        "模板含多余的变量结束符" => "模板含多余的变量结束符",
        "模板变量缺少结束符" => "模板变量缺少结束符",
        "模板标题不能使用正文变量" => "模板标题不能使用正文变量",
        "模板含未知变量" => "模板含未知变量",
        "模板渲染后的标题为空" => "模板渲染后的标题为空",
        "邮件模板须使用 HTML 正文" => "邮件模板须使用 HTML 正文",
        "邮件模板包含不完整的 HTML 标签" => "邮件模板包含不完整的 HTML 标签",
        "邮件模板的 HTML 标签未正确闭合" => "邮件模板的 HTML 标签未正确闭合",
        "邮件模板仅支持无属性的安全 HTML 排版标签" => {
            "邮件模板仅支持无属性的安全 HTML 排版标签"
        }
        "Webhook 模板须为合法 JSON 对象" => "Webhook 模板须为合法 JSON 对象",
        "Webhook 模板变量只能写在字符串值中" => "Webhook 模板变量只能写在字符串值中",
        _ => "通知模板无法渲染",
    };
    bad_request(message)
}
