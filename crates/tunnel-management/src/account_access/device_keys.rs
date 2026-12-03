//! 添加客户端并签发证书，按管理会话读取客户端密钥。

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode, header},
};
use serde::Deserialize;
use serde_json::json;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{ClientMqttBinding, DeviceKeyCipher, MqttAuthentication, MqttCredentialInUse};
use uuid::Uuid;

use super::device_certificate::issue_failure;
use crate::{
    Api, ApiError, MqttProfiles,
    accounts::{auth, session_account},
    failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};

pub(crate) const CREATE_PATH: &str = "/api/v1/clients";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientInput {
    label: String,
    access: Option<ClientAccessInput>,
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
    headers: HeaderMap,
    Json(input): Json<ClientInput>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.read().await;
    role_permissions::authorize(&permissions, &state, &headers, CREATE_PATH, &Method::POST).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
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
    Ok(Json(json!({"id": id})))
}

pub(crate) async fn reveal(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
) -> Api {
    write_guard(&headers)?;
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "查看客户端密钥需要登录管理后台",
        ));
    }
    let actor = session_account(&state, &headers).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    let key = state
        .db
        .reveal_client_key(&cipher, &owner.username, &actor.username, device)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "客户端不存在"))?;
    Ok(Json(json!({"client_key": key})))
}
