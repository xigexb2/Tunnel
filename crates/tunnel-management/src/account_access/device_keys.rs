//! 添加客户端、修改名称以及按管理会话读取或替换登记密钥。

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_protocol::device_key::valid_client_key;
use tunnel_session::State;
use tunnel_storage::{
    ClientDetails, ClientKeyUpdate, ClientMqttBinding, ClientPatch, ClientType, ClientUpdate,
    DeviceKeyCipher, MqttAuthentication, MqttCredentialInUse,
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
pub(crate) const ENDPOINT_KEY_PATH: &str = "/api/v1/endpoints/{id}/key";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientInput {
    label: String,
    #[serde(default)]
    note: String,
    #[serde(default = "apply_global_security_by_default")]
    apply_global_security_group: bool,
    #[serde(default)]
    client_type: ClientType,
    access: Option<ClientAccessInput>,
}

fn apply_global_security_by_default() -> bool {
    true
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
    let details = ClientDetails::new(&input.label, &input.note, input.apply_global_security_group)
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message))?;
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
            .create_keyed_client(&cipher, &owner.username, details, input.client_type)
            .await
            .map_err(issue_failure)?;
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
            details,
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
    Ok(Json(json!({"id": id})))
}

pub(crate) async fn reveal(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    matched: Option<axum::extract::MatchedPath>,
    Path(device): Path<Uuid>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.read().await;
    let path = matched
        .as_ref()
        .filter(|matched| matched.as_str() == ENDPOINT_KEY_PATH)
        .map_or(KEY_PATH, |_| ENDPOINT_KEY_PATH);
    role_permissions::authorize(&permissions, &state, &headers, path, &Method::POST).await?;
    let actor = session_account(&state, &headers).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    if path == ENDPOINT_KEY_PATH
        && !state
            .db
            .endpoint_is_owned(&owner.username, &device.to_string())
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    }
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
    label: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    apply_global_security_group: Option<bool>,
}

/// 原子更新当前账号所属客户端的名称、备注和全局安全组开关。
pub(crate) async fn rename(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    Json(input): Json<ClientNameInput>,
) -> Api {
    write_guard(&headers)?;
    // 变更安全策略时，确保请求取消也不会中断提交后的路由刷新。
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        let details = ClientPatch::new(
            input.label.as_deref(),
            input.note.as_deref(),
            input.apply_global_security_group,
        )
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message))?;
        role_permissions::authorize(&permissions, &state, &headers, CLIENT_PATH, &Method::PATCH)
            .await?;
        let actor = session_account(&state, &headers).await?;
        let owner = auth(&state, &headers, Permission::Configure).await?;
        let result = state
            .db
            .update_client_details(&owner.username, &actor.username, device, details)
            .await
            .map_err(failure)?;
        match result {
            ClientUpdate::Missing => return Err(ApiError(StatusCode::NOT_FOUND, "客户端不存在")),
            ClientUpdate::SecurityChanged => {
                let paths = state
                    .db
                    .security_client_paths(&owner.username, &device.to_string())
                    .await
                    .map_err(failure)?;
                crate::resources::security::refresh_paths(&state, &native, &owner.username, &paths)
                    .await?;
            }
            ClientUpdate::Saved => {}
        }
        Ok(Json(json!({"updated": true})))
    })
    .await
    .map_err(failure)?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplaceKeyInput {
    client_key: Password,
    password: Option<Password>,
    code: Option<Password>,
}

/// 重新认证后替换登记密钥并撤销旧证书，持久化成功才断开该设备的旧会话。
pub(crate) async fn replace(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    matched: Option<axum::extract::MatchedPath>,
    Path(device): Path<Uuid>,
    CredentialJson(input): CredentialJson<ReplaceKeyInput>,
) -> Api {
    write_guard(&headers)?;
    let path = matched
        .as_ref()
        .filter(|matched| matched.as_str() == ENDPOINT_KEY_PATH)
        .map_or(KEY_PATH, |_| ENDPOINT_KEY_PATH);
    role_permissions::authorize(&permissions, &state, &headers, path, &Method::PUT).await?;
    let key = input.client_key;
    if !valid_client_key(&key) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "客户端密钥必须为 64 位小写十六进制字符",
        ));
    }
    let actor = session_account(&state, &headers).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    if path == ENDPOINT_KEY_PATH
        && !state
            .db
            .endpoint_is_owned(&owner.username, &device.to_string())
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    }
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
    // 即使管理请求被取消，也必须完成已提交密钥对应的会话撤销。
    tokio::spawn(async move {
        let guard = state.mapping_gate.write().await;
        role_permissions::authorize(&permissions, &state, &headers, path, &Method::PUT).await?;
        let owner = auth(&state, &headers, Permission::Configure).await?;
        let current = session_account(&state, &headers).await?;
        verify_actor_revision(&actor.username, actor.revision, &current)?;
        match state
            .db
            .update_client_key(
                &cipher,
                &state.issuer,
                &owner.username,
                &actor.username,
                device,
                &key,
            )
            .await
            .map_err(failure)?
        {
            ClientKeyUpdate::Updated => {
                let drain = state.stop_device(&device.to_string()).await;
                // 旧会话退出时也可能需要映射锁，等待期间允许其他客户端正常工作。
                drop(guard);
                tokio::time::timeout(Duration::from_secs(10), drain.wait())
                    .await
                    .map_err(|_| {
                        ApiError(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "客户端密钥已更新，旧会话授权已撤销，但等待连接释放超时，请刷新查看",
                        )
                    })?;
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
