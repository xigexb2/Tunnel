//! 添加客户端、修改名称以及按管理会话读取或替换登记密钥。

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use tunnel_authorization::Permission;
use tunnel_protocol::device_key::valid_client_key;
use tunnel_session::State;
use tunnel_storage::{
    ClientKeyUpdate, ClientMqttBinding, ClientType, DeviceKeyCipher, MqttAuthentication,
    MqttCredentialInUse,
};
use uuid::Uuid;

use super::{device_certificate::issue_failure, rate_limited, verify_actor_revision};
use crate::{
    Api, ApiError, MqttProfiles,
    accounts::{
        auth, session_account,
        totp::{SensitiveProof, confirm_sensitive},
    },
    credential_input::{CredentialJson, Password},
    failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};

pub(crate) const CREATE_PATH: &str = "/api/v1/clients";
pub(crate) const CLIENT_PATH: &str = "/api/v1/clients/{id}";
pub(crate) const KEY_PATH: &str = "/api/v1/clients/{id}/key";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientInput {
    label: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    client_type: ClientType,
    access: Option<ClientAccessInput>,
}

fn validate_note(note: &str) -> Result<&str, ApiError> {
    let note = note.trim();
    if note.len() > 360 || note.chars().any(char::is_control) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "客户端备注最多 360 字节，且不能包含控制字符",
        ));
    }
    Ok(note)
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ClientAccessInput {
    Direct,
    Mqtt {
        profile_id: String,
        authentication: MqttAuthentication,
        credential_ref: Option<String>,
    },
}

pub(crate) async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    profiles: Option<Extension<MqttProfiles>>,
    compat: Option<Extension<crate::compat_clients::CompatClients>>,
    headers: HeaderMap,
    Json(input): Json<ClientInput>,
) -> Api {
    write_guard(&headers)?;
    let note = validate_note(&input.note)?;
    let _guard = state.mapping_gate.read().await;
    role_permissions::authorize(&permissions, &state, &headers, CREATE_PATH, &Method::POST).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    if input.client_type != ClientType::Native {
        if input
            .access
            .as_ref()
            .is_some_and(|access| matches!(access, ClientAccessInput::Mqtt { .. }))
        {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "兼容客户端不支持 MQTT 接入",
            ));
        }
        let availability =
            crate::client_registry::types::Availability::load(compat.as_ref()).await?;
        if !availability.enabled(input.client_type) {
            return Err(ApiError(
                StatusCode::CONFLICT,
                match input.client_type {
                    ClientType::Frp => "FRP 协议已关闭",
                    _ => "中微子协议已关闭",
                },
            ));
        }
        let (id, _) = state
            .db
            .create_keyed_client(&cipher, &owner.username, &input.label, input.client_type)
            .await
            .map_err(issue_failure)?;
        if !note.is_empty() {
            state
                .db
                .update_client_note(
                    &owner.username,
                    Uuid::parse_str(&id).map_err(failure)?,
                    note,
                )
                .await
                .map_err(failure)?;
        }
        return Ok(Json(json!({"id": id})));
    }
    let access = match input.access {
        Some(ClientAccessInput::Mqtt {
            profile_id,
            authentication,
            credential_ref,
        }) => {
            let binding = ClientMqttBinding {
                profile_id,
                authentication,
                credential_ref,
            };
            if !profiles
                .is_some_and(|Extension(profiles)| profiles.allows(&owner.username, &binding))
            {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "MQTT 接入配置或认证方式无效",
                ));
            }
            Some(binding)
        }
        Some(ClientAccessInput::Direct) | None => None,
    };
    let (id, _) = state
        .db
        .create_client_with_access(
            &cipher,
            &state.issuer,
            &owner.username,
            &input.label,
            access.as_ref(),
        )
        .await
        .map_err(|error| {
            if error.is::<MqttCredentialInUse>() {
                ApiError(StatusCode::CONFLICT, "此客户端 MQTT 凭据已被使用")
            } else {
                issue_failure(error)
            }
        })?;
    if !note.is_empty() {
        state
            .db
            .update_client_note(
                &owner.username,
                Uuid::parse_str(&id).map_err(failure)?,
                note,
            )
            .await
            .map_err(failure)?;
    }
    Ok(Json(json!({"id": id})))
}

pub(crate) async fn reveal(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.read().await;
    role_permissions::authorize(&permissions, &state, &headers, KEY_PATH, &Method::POST).await?;
    let actor = session_account(&state, &headers).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    let key = state
        .db
        .reveal_client_key(&cipher, &owner.username, &actor.username, device)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "客户端不存在"))?;
    session_account(&state, &headers).await?;
    Ok(Json(json!({"client_key": key})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientNameInput {
    label: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    apply_global_security_group: Option<bool>,
}

/// 修改当前账号所属客户端的显示名称
pub(crate) async fn rename(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    Json(input): Json<ClientNameInput>,
) -> Api {
    write_guard(&headers)?;
    let label = input.label.trim();
    if label.is_empty() || label.len() > 120 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "客户端名称无效"));
    }
    let note = input
        .note
        .as_deref()
        .map(validate_note)
        .transpose()?
        .unwrap_or("");
    let _guard = state.mapping_gate.read().await;
    role_permissions::authorize(&permissions, &state, &headers, CLIENT_PATH, &Method::PATCH)
        .await?;
    let actor = session_account(&state, &headers).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    if !state
        .db
        .rename_client(&owner.username, &actor.username, device, label)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "客户端不存在"));
    }
    if input.note.is_some() {
        if !state
            .db
            .update_client_note(&owner.username, device, note)
            .await
            .map_err(failure)?
        {
            return Err(ApiError(StatusCode::NOT_FOUND, "客户端不存在"));
        }
    }
    if let Some(apply) = input.apply_global_security_group {
        if !state
            .db
            .update_client_global_security(&owner.username, device, apply)
            .await
            .map_err(failure)?
        {
            return Err(ApiError(StatusCode::NOT_FOUND, "客户端不存在"));
        }
    }
    Ok(Json(json!({"updated": true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplaceKeyInput {
    client_key: Password,
    password: Option<Password>,
    code: Option<Password>,
}

/// 验证本次敏感操作后替换登记密钥，已签发证书仍按原授权生效
pub(crate) async fn replace(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    CredentialJson(input): CredentialJson<ReplaceKeyInput>,
) -> Api {
    write_guard(&headers)?;
    role_permissions::authorize(&permissions, &state, &headers, KEY_PATH, &Method::PUT).await?;
    let key = input.client_key;
    if !valid_client_key(&key) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "客户端密钥必须为 64 位小写十六进制字符",
        ));
    }
    let actor = session_account(&state, &headers).await?;
    {
        let permit = state
            .login_gate
            .clone()
            .try_acquire_owned()
            .map_err(rate_limited)?;
        let state = Arc::clone(&state);
        let actor = actor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            confirm_sensitive(
                &state,
                &actor,
                SensitiveProof {
                    password: input.password,
                    code: input.code,
                },
            )
            .await
        })
        .await
        .map_err(failure)??;
    }
    // 即使验证后的 HTTP 请求被取消，也要让已轮换凭据的全部兼容会话退出。
    tokio::spawn(async move {
        let _guard = state.mapping_gate.write().await;
        role_permissions::authorize(&permissions, &state, &headers, KEY_PATH, &Method::PUT).await?;
        let owner = auth(&state, &headers, Permission::Configure).await?;
        let current = session_account(&state, &headers).await?;
        verify_actor_revision(&actor.username, actor.revision, &current)?;
        let client_type = state
            .db
            .client_type(&device.to_string())
            .await
            .map_err(failure)?;
        match state
            .db
            .update_client_key(&cipher, &owner.username, &actor.username, device, &key)
            .await
            .map_err(failure)?
        {
            ClientKeyUpdate::Updated => {
                if client_type != Some(ClientType::Native) {
                    state.stop_device(&device.to_string()).await;
                }
                Ok(Json(json!({"updated": true})))
            }
            ClientKeyUpdate::Missing => Err(ApiError(StatusCode::NOT_FOUND, "客户端不存在")),
            ClientKeyUpdate::Unavailable => {
                Err(ApiError(StatusCode::CONFLICT, "客户端密钥不可替换"))
            }
            ClientKeyUpdate::Conflict => Err(ApiError(
                StatusCode::CONFLICT,
                "客户端密钥与当前密钥相同或已被使用",
            )),
        }
    })
    .await
    .map_err(failure)?
}
