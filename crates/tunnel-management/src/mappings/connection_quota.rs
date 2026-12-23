//! 原生映射并发连接和来源配额管理接口。

use crate::{Api, ApiError, NativeIngress, auth, failure, write_guard};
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
use tunnel_session::State;
use tunnel_storage::ConnectionQuotaPolicy;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    max_connections: u32,
    max_sources: u32,
    aggregate_ipv6_64: bool,
    revision: String,
}

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new().route(
        "/api/v1/mapping-connection-quotas/{*path}",
        get(read).put(update),
    )
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let path = format!("/{path}");
    let _guard = state.mapping_gate.read().await;
    native_mapping(&state, &account.username, &path).await?;
    let policy = state
        .db
        .connection_quota(&account.username, &path)
        .await
        .map_err(failure)?;
    Ok(Json(view(policy)))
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
    let path = format!("/{path}");
    let guard = state.mapping_gate.write().await;
    native_mapping(&state, &account.username, &path).await?;
    let previous = state
        .db
        .connection_quota(&account.username, &path)
        .await
        .map_err(failure)?;
    let revision = input
        .revision
        .parse::<i64>()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "连接配额版本必须为十进制整数"))?;
    if previous.revision != revision {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "连接配额配置已变化，请重新加载",
        ));
    }
    let policy = ConnectionQuotaPolicy {
        max_connections: input.max_connections,
        max_sources: input.max_sources,
        aggregate_ipv6_64: input.aggregate_ipv6_64,
        revision,
    };
    policy
        .validate()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "连接配额策略无效"))?;
    let stored = state
        .db
        .save_connection_quota(&account.username, &path, policy)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "连接配额配置已变化，请重新加载",
        ))?;
    native
        .refresh_connection_quota(&account.username, &path, stored)
        .await;
    state.history.operation(
        &account.username,
        &path,
        "mapping_connection_quota_saved",
        "success",
    );
    drop(guard);
    Ok(Json(view(stored)))
}

fn view(policy: ConnectionQuotaPolicy) -> Value {
    json!({
        "max_connections": policy.max_connections,
        "max_sources": policy.max_sources,
        "aggregate_ipv6_64": policy.aggregate_ipv6_64,
        "revision": policy.revision.to_string(),
    })
}

async fn native_mapping(state: &State, owner: &str, path: &str) -> Result<(), ApiError> {
    let mapping = state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射不存在"))?;
    if mapping.port.is_none() || !matches!(mapping.kind.as_str(), "tcp" | "udp") {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "连接配额仅适用于原生 TCP 或 UDP 映射",
        ));
    }
    Ok(())
}
