//! 管理员通过浏览器管理平台账号的 SSH 反向监听授权。

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::ssh_grants::{SshIdentityChange, SshIdentityInput};
use uuid::Uuid;

use super::{Api, ApiError, auth, failure, write_guard};

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/ssh-gateway-identities", get(list))
        .route(
            "/api/v1/ssh-gateway-identities/{owner}",
            put(set).delete(revoke),
        )
        .layer(DefaultBodyLimit::max(4096))
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let identities = state
        .db
        .ssh_gateway_identities(false)
        .await
        .map_err(failure)?;
    Ok(Json(json!(identities)))
}

async fn set(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(owner): Path<String>,
    Json(input): Json<SshIdentityInput>,
) -> Api {
    write_guard(&headers)?;
    let actor = auth(&state, &headers, Permission::Accounts).await?;
    validate_owner(&owner)?;
    let _guard = state.mapping_gate.write().await;
    if !native
        .config()
        .is_some_and(|config| input.ports.iter().all(|port| config.allows_port(*port)))
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "反向 TCP 端口与服务端专用入口冲突或超出范围",
        ));
    }
    match state
        .db
        .set_ssh_gateway_identity(&owner, input)
        .await
        .map_err(failure)?
    {
        SshIdentityChange::Applied(identity) => {
            state
                .history
                .operation(&actor.username, &owner, "ssh_identity_saved", "success");
            Ok(Json(json!(identity)))
        }
        SshIdentityChange::Conflict => Err(conflict()),
        SshIdentityChange::Ineligible => Err(ApiError(
            StatusCode::BAD_REQUEST,
            "SSH 归属账号须有配置权限并完成首次密码修改",
        )),
        SshIdentityChange::PortDenied => Err(ApiError(
            StatusCode::BAD_REQUEST,
            "反向 TCP 端口未登记或未获授权",
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    expected_revision: Uuid,
}

async fn revoke(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(owner): Path<String>,
    Query(input): Query<Revoke>,
) -> Api {
    write_guard(&headers)?;
    let actor = auth(&state, &headers, Permission::Accounts).await?;
    validate_owner(&owner)?;
    if !state
        .db
        .revoke_ssh_gateway_identity(&owner, input.expected_revision)
        .await
        .map_err(failure)?
    {
        return Err(conflict());
    }
    state
        .history
        .operation(&actor.username, &owner, "ssh_identity_revoked", "success");
    Ok(Json(json!({"revoked": true})))
}

fn validate_owner(owner: &str) -> Result<(), ApiError> {
    if (1..=40).contains(&owner.len())
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Ok(());
    }
    Err(ApiError(StatusCode::BAD_REQUEST, "SSH 归属账号格式无效"))
}

fn conflict() -> ApiError {
    ApiError(
        StatusCode::CONFLICT,
        "SSH 授权版本已变更，或公钥、端口已被占用",
    )
}
