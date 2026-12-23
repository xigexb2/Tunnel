//! 原生映射主用、备用和备份目标的故障转移策略接口。

use super::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{FailoverMember, NativeFailoverPolicy};

const PATH: &str = "/api/v1/native-route-failover/{*path}";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    threshold: u32,
    cooldown_secs: u32,
    members: Vec<FailoverMember>,
    revision: String,
}

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new().route(PATH, get(read).put(update))
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let path = format!("/{path}");
    require_native(&state, &account.username, &path).await?;
    let policy = state
        .db
        .native_failover_policy(&account.username, &path)
        .await
        .map_err(failure)?;
    Ok(Json(
        json!({"threshold":policy.threshold,"cooldown_secs":policy.cooldown_secs,"members":policy.members,"revision":policy.revision.to_string()}),
    ))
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
    let _guard = state.mapping_gate.write().await;
    let mapping = require_native(&state, &account.username, &path).await?;
    let revision = input
        .revision
        .parse::<i64>()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "故障转移版本无效"))?;
    let policy = NativeFailoverPolicy {
        threshold: input.threshold,
        cooldown_secs: input.cooldown_secs,
        members: input.members,
        revision,
    };
    policy
        .validate()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "故障转移策略无效"))?;
    let backends = state
        .db
        .native_route_backends(&account.username, &path)
        .await
        .map_err(failure)?;
    let mut targets = std::collections::HashSet::new();
    targets.insert((mapping.provider.clone(), mapping.target.clone()));
    targets.extend(
        backends
            .iter()
            .map(|backend| (backend.provider.clone(), backend.target.to_string())),
    );
    for member in &policy.members {
        if !targets.contains(&(member.provider.clone(), member.target.to_string())) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "故障转移目标必须来自当前映射后端",
            ));
        }
    }
    let stored = state
        .db
        .save_native_failover_policy(
            &account.username,
            &path,
            policy,
            revision,
            tunnel_pki::now(),
        )
        .await
        .map_err(|error| {
            if error.to_string().contains("版本") {
                ApiError(StatusCode::CONFLICT, "故障转移策略已变化，请重新加载")
            } else {
                failure(error)
            }
        })?
        .ok_or(ApiError(StatusCode::CONFLICT, "故障转移策略未保存"))?;
    native
        .refresh_failover_policy(&account.username, &path, stored.clone())
        .await;
    Ok(Json(
        json!({"threshold":stored.threshold,"cooldown_secs":stored.cooldown_secs,"members":stored.members,"revision":stored.revision.to_string()}),
    ))
}

async fn require_native(
    state: &State,
    owner: &str,
    path: &str,
) -> Result<tunnel_storage::Mapping, ApiError> {
    let mapping = state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射不存在"))?;
    if mapping.port.is_none() || !matches!(mapping.kind.as_str(), "tcp" | "udp") {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "故障转移仅适用于原生 TCP 或 UDP 映射",
        ));
    }
    Ok(mapping)
}
