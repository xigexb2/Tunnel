//! 从已应用的配置快照查询访问者及实际监听状态

use super::{Api, ApiState, Applied, authenticate, listener_key};
use crate::config::{Visitor, VisitorProtocol, VisitorSource};
use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Serialize;
use serde_json::json;
use std::net::SocketAddr;

#[derive(Serialize)]
pub(super) struct VisitorSummary<'a> {
    name: &'a str,
    path: &'a str,
    listen: SocketAddr,
    protocol: VisitorProtocol,
    state: &'static str,
}

pub(super) fn summary<'a>(applied: &Applied, visitor: &'a Visitor) -> VisitorSummary<'a> {
    let state = if !visitor.enabled {
        "disabled"
    } else if applied
        .bindings
        .get(&listener_key(visitor))
        .is_some_and(|binding| !binding.task.is_finished())
    {
        "listening"
    } else {
        "failed"
    };
    VisitorSummary {
        name: &visitor.name,
        path: &visitor.route.path,
        listen: visitor.listen,
        protocol: visitor.protocol,
        state,
    }
}

pub(super) async fn detail(
    State(state): State<ApiState>,
    headers: HeaderMap,
    name: Result<Path<String>, PathRejection>,
) -> Api {
    authenticate(&state, &headers)?;
    let Path(name) = name.map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "访问者名称编码无效" })),
        )
    })?;
    let applied = state.supervisor.applied.lock().await;
    let visitor = applied
        .visitors
        .iter()
        .find(|visitor| visitor.name == name)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "访问者不存在" })),
            )
        })?;
    let source = match &visitor.source {
        VisitorSource::Main => json!({ "kind": "main" }),
        VisitorSource::Include(file) => {
            json!({ "kind": "include", "file": file.to_string_lossy() })
        }
    };
    Ok(Json(json!({
        "revision": applied.revision,
        "visitor": summary(&applied, visitor),
        "enabled": visitor.enabled,
        "source": source,
    })))
}
