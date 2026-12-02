//! 管理各渠道的场景模板，预览使用与投递相同的渲染规则。

use super::*;
use tunnel_notifications::templates::{self, SCENARIOS, TITLE_BYTES, VARIABLES};
use tunnel_storage::notifications::{ChannelTemplate, NotificationChannel, NotificationMessage};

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
    let items: Vec<_> = SCENARIOS
        .iter()
        .flat_map(|(event, _, _)| {
            phases(event).iter().map(|phase| {
                let custom = configured
                    .iter()
                    .find(|row| row.event_type == *event && row.phase == *phase);
                summary(&channel.kind, event, phase, custom)
            })
        })
        .collect();
    let variables: Vec<_> = VARIABLES
        .iter()
        .map(|(name, label)| json!({ "name": name, "label": label }))
        .collect();
    Ok(Json(json!({
        "kind": channel.kind, "format": templates::body_format(&channel.kind), "items": items, "variables": variables,
        "limits": {"title_bytes": TITLE_BYTES, "body_bytes": templates::body_bytes(&channel.kind)}
    })))
}

pub(super) async fn save(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((id, event, phase)): ScenarioPath,
    Json(input): Json<SaveInput>,
) -> Api {
    write_guard(&headers)?;
    let channel = owned(&state, &headers, &id).await?;
    let sample = sample(&event, &phase)?;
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
    let _ = sample(&event, &phase)?;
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
    let sample = sample(&event, &phase)?;
    let (title, body) = templates::render_sample(&channel.kind, &input.title, &input.body, &sample)
        .map_err(render_error)?;
    Ok(Json(
        json!({ "title": title, "body": body, "format": templates::body_format(&channel.kind) }),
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

pub(super) fn sample(event_type: &str, phase: &str) -> Result<NotificationMessage, ApiError> {
    let title = templates::scenario_title(event_type)
        .filter(|_| phases(event_type).contains(&phase))
        .ok_or_else(|| bad_request("通知场景或阶段无效"))?;
    let (body, resource, severity) = match phase {
        "test" => ("示例通知渠道已接通。".into(), "", "info"),
        "recovery" => (
            format!("示例资源的「{title}」告警已恢复。"),
            "示例资源",
            "warning",
        ),
        _ => (
            format!("示例资源触发「{title}」告警。"),
            "示例资源",
            "warning",
        ),
    };
    Ok(NotificationMessage {
        title: title.into(),
        body,
        resource: resource.into(),
        event_type: event_type.into(),
        severity: severity.into(),
        phase: Some(phase.into()),
    })
}

fn summary(kind: &str, event: &str, phase: &str, custom: Option<&ChannelTemplate>) -> Value {
    let built_in = templates::built_in_template(kind, event, phase);
    let default_content = built_in
        .as_ref()
        .map(|(title, body)| json!({ "title": title, "body": body }));
    let (title, body) = match custom {
        Some(row) => (
            row.title.as_str(),
            templates::editable_body(kind, &row.title, &row.body),
        ),
        None => built_in.as_ref().map_or_else(
            || ("", "".into()),
            |(title, body)| (title.as_str(), body.as_str().into()),
        ),
    };
    json!({
        "event_type": event, "phase": phase, "title": title, "body": body, "customized": custom.is_some(),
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
