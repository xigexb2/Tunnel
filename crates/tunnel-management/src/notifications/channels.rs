//! 渠道配置加密边界及限频测试入口

use super::*;
use crate::credential_input::{Envelope, decrypt_bounded};
use axum::{
    extract::{FromRequest, Request},
    response::{IntoResponse, Response},
};
use tunnel_storage::notifications::{NotificationChannel, NotificationMessage};
use uuid::Uuid;

// 渠道配置最多 8 KiB，额外空间用于名称、类型与版本字段。
const MAX_CHANNEL_FORM_BYTES: usize = 9 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    name: String,
    kind: String,
    enabled: bool,
    config: Option<Value>,
    revision: Option<i64>,
}

pub(super) struct ChannelInput(Change);

#[derive(Deserialize)]
#[serde(untagged)]
enum ChannelForm {
    Encrypted(Envelope),
    Plain(Change),
}

impl<S: Send + Sync> FromRequest<S> for ChannelInput {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = request.into_parts();
        write_guard(&parts.headers).map_err(IntoResponse::into_response)?;
        let Json(form) =
            Json::<ChannelForm>::from_request(Request::from_parts(parts.clone(), body), state)
                .await
                .map_err(IntoResponse::into_response)?;
        match form {
            ChannelForm::Plain(change) => Ok(Self(change)),
            ChannelForm::Encrypted(envelope) => {
                decrypt_bounded(&parts, envelope, MAX_CHANNEL_FORM_BYTES)
                    .map(Self)
                    .map_err(IntoResponse::into_response)
            }
        }
    }
}

pub(super) async fn list(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    cipher_extension: CipherExtension,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let rows = state
        .db
        .notification_channels(&account.username)
        .await
        .map_err(store_error)?;
    Ok(Json(json!({
        "enabled": cipher(cipher_extension).is_ok(),
        "channels": rows.iter().map(summary).collect::<Vec<_>>(),
    })))
}

pub(super) async fn get_one(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let channel = required(&state, &account.username, &id).await?;
    let (rules, deliveries) = tokio::try_join!(
        state.db.alert_rules(&account.username),
        state
            .db
            .notification_deliveries(&account.username, Some(&channel.id), 5)
    )
    .map_err(store_error)?;
    let rules: Vec<_> = rules
        .into_iter()
        .filter(|rule| {
            rule.channel_ids
                .iter()
                .any(|channel_id| channel_id == &channel.id)
        })
        .map(|rule| json!({ "id": rule.id, "name": rule.name, "enabled": rule.enabled == 1 }))
        .collect();
    let mut result = summary(&channel);
    result["references"] = json!(rules);
    result["recent_deliveries"] = json!(deliveries.into_iter().map(|row| json!({
        "id": row.id, "channel_id": row.channel_id, "channel_name": row.channel_name,
        "event_type": row.event_type, "source": row.source, "status": row.status, "attempts": row.attempts,
        "max_attempts": row.max_attempts, "created_at": row.created_at, "next_at": row.next_at,
        "finished_at": row.finished_at, "elapsed_ms": row.elapsed_ms, "result_code": row.result_code,
    })).collect::<Vec<_>>());
    Ok(Json(result))
}

pub(super) async fn create(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    cipher_extension: CipherExtension,
    ChannelInput(mut change): ChannelInput,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let cipher = cipher(cipher_extension)?;
    let config = change
        .config
        .take()
        .ok_or_else(|| bad_request("需提供完整渠道配置"))?;
    let mut channel = updated(account.username, Uuid::new_v4().to_string(), 1, change);
    channel.sealed_config = seal(&cipher, &channel, &config)?;
    state
        .db
        .create_notification_channel(&channel)
        .await
        .map_err(store_error)?;
    Ok((StatusCode::CREATED, Json(summary(&channel))))
}

pub(super) async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    cipher_extension: CipherExtension,
    Path(id): Path<String>,
    ChannelInput(mut change): ChannelInput,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let cipher = cipher(cipher_extension)?;
    let prior = required(&state, &account.username, &id).await?;
    let revision = change
        .revision
        .ok_or_else(|| bad_request("需提供渠道版本"))?;
    let config = change.config.take();
    let mut channel = updated(account.username, id, revision, change);
    channel.sealed_config = match config {
        Some(value) => seal(&cipher, &channel, &value)?,
        None if channel.kind == prior.kind => prior.sealed_config,
        None => return Err(bad_request("更换渠道类型时需提供完整配置")),
    };
    if !state
        .db
        .update_notification_channel(&channel)
        .await
        .map_err(store_error)?
    {
        return Err(store_error(NotificationStoreError::Conflict.into()));
    }
    channel.revision += 1;
    Ok(Json(summary(&channel)))
}

pub(super) async fn delete(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(version): Query<Revision>,
) -> Result<StatusCode, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    required(&state, &account.username, &id).await?;
    if !state
        .db
        .delete_notification_channel(&account.username, &id, version.revision)
        .await
        .map_err(store_error)?
    {
        return Err(store_error(NotificationStoreError::Conflict.into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn test(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    cipher_extension: CipherExtension,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    validate_id(&id)?;
    cipher(cipher_extension)?;
    let message = NotificationMessage {
        phase: Some("test".into()),
        title: "通知渠道测试".into(),
        body: "xigexb-tunnel 已通过当前渠道发送测试通知。".into(),
        event_type: "channel_test".into(),
        severity: "info".into(),
        resource: String::new(),
    };
    let operation = state
        .db
        .queue_notification_test(&account.username, &id, &message, tunnel_pki::now())
        .await
        .map_err(store_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "operation_id": operation })),
    ))
}

async fn required(state: &State, owner: &str, id: &str) -> Result<NotificationChannel, ApiError> {
    validate_id(id)?;
    state
        .db
        .notification_channel(owner, id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| store_error(NotificationStoreError::NotFound.into()))
}

fn updated(owner: String, id: String, revision: i64, change: Change) -> NotificationChannel {
    NotificationChannel {
        owner,
        id,
        revision,
        name: change.name.trim().into(),
        kind: change.kind,
        enabled: i64::from(change.enabled),
        sealed_config: String::new(),
    }
}

fn summary(channel: &NotificationChannel) -> Value {
    json!({
        "id": channel.id, "name": channel.name, "kind": channel.kind,
        "enabled": channel.enabled == 1, "revision": channel.revision,
    })
}

fn seal(
    cipher: &NotificationCipher,
    channel: &NotificationChannel,
    config: &Value,
) -> Result<String, ApiError> {
    tunnel_notifications::validate_channel(&channel.kind, config)
        .map_err(|_| bad_request("渠道配置未通过校验，请检查必填字段与目标地址"))?;
    cipher
        .seal(channel, config)
        .map_err(|_| bad_request("渠道配置无法加密，请检查大小"))
}
