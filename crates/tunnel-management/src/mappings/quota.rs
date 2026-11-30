//! 通过映射权限配置双向硬配额，预留量使用十进制字符串显示

use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_protocol::p2p::LEASE_SECONDS;
use tunnel_session::{State, history::now_ms};
use tunnel_storage::{Mapping, RouteQuotaRow};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    #[serde(deserialize_with = "Option::deserialize")]
    ingress: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    egress: Option<String>,
    revision: String,
}

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/mapping-quotas/{*path}", get(read).put(update))
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let path = format!("/{path}");
    let _guard = state.mapping_gate.read().await;
    mapping(&state, &account.username, &path).await?;
    let quota = state
        .db
        .route_quota(&account.username, &path)
        .await
        .map_err(failure)?;
    Ok(Json(view(quota.as_ref())))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<Input>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let revision = decimal(&input.revision)?;
    let ingress = input
        .ingress
        .as_deref()
        .map(decimal)
        .transpose()?
        .unwrap_or(-1);
    let egress = input
        .egress
        .as_deref()
        .map(decimal)
        .transpose()?
        .unwrap_or(-1);
    let path = format!("/{path}");
    let guard = state.mapping_gate.clone().write_owned().await;
    // 即使浏览器断开也完成落库和撤权，避免只写库而漏掉在途连接
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let mapping = mapping(&state, owner, &path).await?;
        let previous = state.db.route_quota(owner, &path).await.map_err(failure)?;
        if previous.as_ref().map_or(0, |row| row.revision) != revision {
            return Err(conflict());
        }
        if previous
            .as_ref()
            .is_some_and(|row| row.ingress_limit == ingress && row.egress_limit == egress)
            || (previous.is_none() && ingress < 0 && egress < 0)
        {
            return Ok(Json(view(previous.as_ref())));
        }
        let policy = if mapping.port.is_some() {
            state.db.route_access(owner, &path).await.map_err(failure)?
        } else {
            None
        };
        let old_enabled = previous
            .as_ref()
            .is_some_and(|row| row.ingress_limit >= 0 || row.egress_limit >= 0);
        let new_enabled = ingress >= 0 || egress >= 0;
        // 已失去信令的旧直连只能等协议租约到期，启用首个硬配额时先排空这一窗口
        let relay_after = match (mapping.kind.as_str(), old_enabled, new_enabled) {
            ("xtcp", false, true) => now_ms().saturating_add(LEASE_SECONDS * 1000),
            (_, true, true) => previous.as_ref().map_or(0, |row| row.relay_after),
            _ => 0,
        };
        let row = state
            .db
            .save_route_quota(owner, &path, ingress, egress, revision, relay_after)
            .await
            .map_err(failure)?
            .ok_or_else(conflict)?;
        let result = view(Some(&row));
        state.publish_route_quota(row).await;
        if mapping.port.is_some() {
            native
                .refresh_access(&state, owner, std::slice::from_ref(&path), policy)
                .await;
        } else {
            state.stop_route(owner, &path).await;
        }
        state
            .history
            .operation(owner, &path, "mapping_quota_saved", "success");
        Ok(Json(result))
    })
    .await
    .map_err(failure)?
}

fn decimal(input: &str) -> Result<i64, ApiError> {
    if !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "配额和版本必须为非负十进制整数",
        ));
    }
    input
        .parse()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "配额或版本超出 64 位整数范围"))
}

fn conflict() -> ApiError {
    ApiError(StatusCode::CONFLICT, "配额配置已变化，请重新加载")
}

async fn mapping(state: &State, owner: &str, path: &str) -> Result<Mapping, ApiError> {
    state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射不存在"))
}

fn view(row: Option<&RouteQuotaRow>) -> Value {
    let limit = |value: i64| (value >= 0).then(|| value.to_string());
    json!({
        "ingress": row.and_then(|value| limit(value.ingress_limit)),
        "egress": row.and_then(|value| limit(value.egress_limit)),
        "ingress_reserved": row.map_or(0, |value| value.ingress_reserved).to_string(),
        "egress_reserved": row.map_or(0, |value| value.egress_reserved).to_string(),
        "revision": row.map_or(0, |value| value.revision).to_string(),
        "relay_after_ms": row.map_or(0, |value| value.relay_after),
    })
}
