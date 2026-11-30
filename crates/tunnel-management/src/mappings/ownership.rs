//! 管理员显式授予和收回本地映射的配置所有权。

use super::{find, lifecycle::parse_revision};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashSet, net::SocketAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{MAX_ALLOWED_TARGETS, MappingOwnership};

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/mapping-ownership/{*path}", get(read).put(write))
}

#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
enum Input {
    Managed {
        expected_revision: String,
    },
    Local {
        expected_revision: String,
        allowed_targets: Vec<SocketAddr>,
    },
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let path = format!("/{path}");
    let _gate = state.mapping_gate.read().await;
    find(&state, &account.username, &path).await?;
    let (change, ownership) = tokio::try_join!(
        state.db.mapping_change(&account.username, &path),
        state.db.mapping_ownership(&account.username, &path),
    )
    .map_err(failure)?;
    let mut result = view(ownership.as_ref());
    result["desired_revision"] = json!(change.map_or(0, |row| row.version.revision).to_string());
    Ok(Json(result))
}

async fn write(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<Input>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let (expected, targets) = match &input {
        Input::Managed { expected_revision } => (parse_revision(expected_revision)?, None),
        Input::Local {
            expected_revision,
            allowed_targets,
        } => {
            validate_targets(allowed_targets)?;
            (
                parse_revision(expected_revision)?,
                Some(allowed_targets.as_slice()),
            )
        }
    };
    let path = format!("/{path}");
    let _gate = state.mapping_gate.write().await;
    let mapping = find(&state, owner, &path).await?;
    if mapping.port.is_some() || !matches!(mapping.kind.as_str(), "tcp" | "udp") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "仅设备业务入口 TCP 和 UDP 映射支持交接",
        ));
    }
    if !state
        .db
        .owns_provider(owner, &mapping.provider)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::FORBIDDEN, "映射提供端无权接受委托"));
    }
    let revision = state
        .db
        .change_mapping_ownership(owner, &mapping, expected, targets)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "映射配置版本已变化或正在应用",
        ))?;
    let ownership = state
        .db
        .mapping_ownership(owner, &path)
        .await
        .map_err(failure)?;
    state.history.operation(
        owner,
        &path,
        if ownership.is_some() {
            "mapping_delegate"
        } else {
            "mapping_reclaim"
        },
        "success",
    );
    let mut result = view(ownership.as_ref());
    result["desired_revision"] = json!(revision.to_string());
    Ok(Json(result))
}

fn validate_targets(targets: &[SocketAddr]) -> Result<(), ApiError> {
    if targets.is_empty() || targets.len() > MAX_ALLOWED_TARGETS {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "委托需要 1 到 32 个精确目标",
        ));
    }
    let mut unique = HashSet::with_capacity(targets.len());
    for &target in targets {
        if tunnel_protocol::validate_target(target).is_err() || !unique.insert(target) {
            return Err(ApiError(StatusCode::BAD_REQUEST, "委托目标无效或重复"));
        }
    }
    Ok(())
}

pub(super) fn view(ownership: Option<&MappingOwnership>) -> Value {
    match ownership {
        Some(source) => json!({
            "config_source": "local", "local_provider": source.provider,
            "local_allowed_targets": source.allowed_targets,
        }),
        None => json!({ "config_source": "managed" }),
    }
}

pub(super) async fn require_managed(
    state: &State,
    owner: &str,
    path: &str,
) -> Result<(), ApiError> {
    if state
        .db
        .mapping_ownership(owner, path)
        .await
        .map_err(failure)?
        .is_some()
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "映射当前由提供端维护，请先显式收回所有权",
        ));
    }
    Ok(())
}
