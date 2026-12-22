//! 公网域名批量删除及占用检查。

use super::registered_domain;
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Json,
    extract::{Path, State as AppState, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DomainDeleteInput {
    hosts: Vec<String>,
}

/// 删除单个域名，删除前拒绝所有证书、路由、入口和续签引用。
pub(super) async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let domain = registered_domain(&state, &host).await?;
    if account.role != "admin" && domain.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权删除该域名"));
    }
    if !state
        .db
        .public_domain_delete_blockers(&domain.host, &domain.owner)
        .await
        .map_err(failure)?
        .is_empty()
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "请先移除域名关联的证书、路由、入口和续签策略",
        ));
    }
    if !state
        .db
        .delete_public_domain(&domain.host)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "域名记录已变化或续签正在执行",
        ));
    }
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &domain.host, "delete", "public_domain");
    Ok(Json(json!({"deleted": true})))
}

/// 批量删除前逐项检查证书、路由、入口和续签策略引用。
pub(super) async fn remove_batch(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    payload: Result<Json<DomainDeleteInput>, JsonRejection>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let Json(input) = payload.map_err(|_| ApiError(StatusCode::BAD_REQUEST, "域名删除参数无效"))?;
    if input.hosts.is_empty() || input.hosts.len() > 100 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "域名删除数量无效"));
    }
    let _guard = state.mapping_gate.write().await;
    let mut deleted = 0;
    let mut blocked = Vec::new();
    for host in input.hosts {
        let domain = match registered_domain(&state, &host).await {
            Ok(domain) => domain,
            Err(_) => {
                blocked.push(json!({"host": host, "reason": "not_found"}));
                continue;
            }
        };
        if account.role != "admin" && domain.owner != account.username {
            blocked.push(json!({"host": domain.host, "reason": "forbidden"}));
            continue;
        }
        let blockers = state
            .db
            .public_domain_delete_blockers(&domain.host, &domain.owner)
            .await
            .map_err(failure)?;
        if !blockers.is_empty() {
            blocked.push(json!({"host": domain.host, "blockers": blockers}));
            continue;
        }
        if state
            .db
            .delete_public_domain(&domain.host)
            .await
            .map_err(failure)?
        {
            deleted += 1;
        }
    }
    if deleted > 0 {
        state.domain_certificates_changed.send_replace(());
        state.history.operation(
            &account.username,
            "public-domains",
            "delete",
            "public_domain_batch",
        );
    }
    Ok(Json(json!({"deleted": deleted, "blocked": blocked})))
}
