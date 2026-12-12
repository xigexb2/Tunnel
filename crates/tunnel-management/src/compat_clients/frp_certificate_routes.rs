//! 按客户端归属和预期指纹管理 FRP 实例身份。
//!
//! author: xigexb
//! data: 2026-12-12T13:34:53+08:00
//! since: 0.0.2

use super::{
    CompatClients,
    routes::envelope,
    store::{InvalidFrpClientCertificate, unavailable},
};
use crate::{
    Api, ApiError,
    accounts::auth,
    failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::ClientType;
use uuid::Uuid;
use zeroize::Zeroizing;

const PATH: &str = "/api/v1/clients/{id}/frp-certificate";
const CLEAR_LIMIT: usize = 160 * 1024;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Inspect,
    Generate {
        expected_fingerprint: Option<String>,
    },
    Import {
        expected_fingerprint: Option<String>,
        certificate_pem: String,
        private_key_pem: Zeroizing<String>,
    },
    Revoke {
        expected_fingerprint: String,
    },
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route(
        PATH,
        post(manage).layer(DefaultBodyLimit::max(CLEAR_LIMIT * 4 / 3 + 1024)),
    )
}

async fn manage(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    Extension(permissions): Extension<RolePermissions>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    request: Request,
) -> Api {
    write_guard(&headers)?;
    let input: Action = envelope(request, CLEAR_LIMIT).await?;
    let device = id.to_string();
    if matches!(&input, Action::Inspect) {
        let _guard = state.mapping_gate.read().await;
        authorize(&state, &permissions, &headers, &device, &input).await?;
        let fingerprint = store
            .frp_client_fingerprint(id)
            .await
            .map_err(unavailable)?;
        return Ok(Json(json!({"fingerprint":fingerprint})));
    }
    // 已提交的证书替换及会话失效在同一写锁内完成，浏览器断开也继续处理。
    tokio::spawn(async move {
        let _guard = state.mapping_gate.write().await;
        let actor = authorize(&state, &permissions, &headers, &device, &input).await?;
        let (action, expected, replacement) = match input {
            Action::Generate {
                expected_fingerprint,
            } => ("generate_frp_certificate", expected_fingerprint, None),
            Action::Import {
                expected_fingerprint,
                certificate_pem,
                private_key_pem,
            } => (
                "import_frp_certificate",
                expected_fingerprint,
                Some((certificate_pem, private_key_pem)),
            ),
            Action::Revoke {
                expected_fingerprint,
            } => {
                if !store
                    .revoke_frp_client_certificate(id, &expected_fingerprint)
                    .await
                    .map_err(unavailable)?
                {
                    return Err(conflict());
                }
                state
                    .history
                    .operation(&actor, &device, "revoke_frp_certificate", "success");
                return Ok(Json(json!({"fingerprint":null})));
            }
            Action::Inspect => unreachable!(),
        };
        let fingerprint = store
            .replace_frp_client_certificate(id, expected.as_deref(), replacement)
            .await
            .map_err(|error| {
                if error.is::<InvalidFrpClientCertificate>() {
                    ApiError(
                        StatusCode::BAD_REQUEST,
                        "证书链、证书用途、签发 CA 或私钥不匹配",
                    )
                } else {
                    unavailable(error)
                }
            })?
            .ok_or_else(conflict)?;
        state.history.operation(&actor, &device, action, "success");
        Ok(Json(json!({"fingerprint":fingerprint})))
    })
    .await
    .map_err(failure)?
}

/// 启停和删除使用同一映射写锁，路由中间件之后再核对当前会话及客户端归属。
async fn authorize(
    state: &State,
    permissions: &RolePermissions,
    headers: &HeaderMap,
    device: &str,
    action: &Action,
) -> Result<String, ApiError> {
    let owner = auth(state, headers, Permission::Configure).await?;
    let grants = role_permissions::effective(permissions, &owner).await;
    if !grants.contains("clients.key")
        || (!matches!(action, Action::Inspect) && !grants.contains("clients.configure"))
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "当前账号未获此证书操作授权",
        ));
    }
    if state
        .db
        .device_owner(device)
        .await
        .map_err(failure)?
        .as_deref()
        != Some(owner.username.as_str())
        || state.db.client_type(device).await.map_err(failure)? != Some(ClientType::Frp)
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "FRP 客户端不存在"));
    }
    Ok(owner.username)
}

fn conflict() -> ApiError {
    ApiError(StatusCode::CONFLICT, "实例证书已更新，请刷新后重试")
}
