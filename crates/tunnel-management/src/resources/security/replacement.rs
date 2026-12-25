//! 校验已确认的源组范围，持久化并发布整组换绑。

use super::{REPLACE, conflict, group_missing};
use crate::{
    ApiError, auth, failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::SecurityChange;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplaceInput {
    source_revision: String,
    target_id: Uuid,
    target_revision: String,
}

pub(super) async fn replace(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(source_id): Path<Uuid>,
    Json(input): Json<ReplaceInput>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    if source_id == input.target_id
        || input.source_revision.len() != 43
        || input.target_revision.len() != 43
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "安全组或确认版本无效"));
    }
    let guard = state.mapping_gate.clone().write_owned().await;
    // 请求中断后仍要完成已经开始的持久化和运行态切换。
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(&permissions, &state, &headers, REPLACE, &Method::POST).await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
        let owner = &account.username;
        match state
            .db
            .replace_security_bindings(
                owner,
                &source_id.to_string(),
                &input.source_revision,
                &input.target_id.to_string(),
                &input.target_revision,
            )
            .await
            .map_err(failure)?
        {
            SecurityChange::Missing => Err(group_missing()),
            SecurityChange::Conflict(current) => Ok(conflict(
                "源安全组、目标安全组或关联入口已变更，请重新核对",
                current,
            )),
            SecurityChange::Applied((paths, _access)) => {
                // 全局安全组可能影响其他账号，统一按三层策略重算全部运行入口。
                native.refresh_all_access(&state).await;
                Ok(Json(json!({
                    "group_id": input.target_id, "paths": paths, "revocation_requested": true,
                }))
                .into_response())
            }
        }
    })
    .await
    .map_err(failure)?
}
