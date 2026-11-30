//! 本机先保存设备发布意图，收到网关回执后再确认生效版本。

use super::{Api, ApiState, api::ApiError, authenticate, bad_config};
use crate::config::provider_store::{self, LocalPublication};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use tunnel_device_identity::mapping_source;
use tunnel_protocol::mapping_source::{Edit, Publish, Rejection};

pub(super) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/provider/mappings", get(list))
        .route("/api/v1/provider/mappings/{*path}", put(write))
        .layer(DefaultBodyLimit::max(1024))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    expected_revision: String,
    label: String,
    target: SocketAddr,
}

async fn list(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    let path = state
        .supervisor
        .startup
        .provider_store_file
        .as_deref()
        .ok_or_else(disabled)?;
    let document = provider_store::read_document(path)
        .await
        .map_err(unavailable)?;
    Ok(Json(json!({
        "mappings": document.mappings.values().map(view).collect::<Vec<_>>(),
    })))
}

async fn write(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<Input>,
) -> Api {
    authenticate(&state, &headers)?;
    let revision = input
        .expected_revision
        .parse::<i64>()
        .ok()
        .filter(|revision| *revision >= 0 && revision.to_string() == input.expected_revision)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "映射配置版本无效"))?;
    let publication = Publish::new(
        format!("/{path}"),
        revision,
        Edit {
            label: input.label,
            target: input.target,
        },
    );
    publication.validate().map_err(bad_config)?;
    tokio::spawn(async move { apply(state, publication).await })
        .await
        .map_err(|error| unavailable(error.into()))?
}

async fn apply(state: ApiState, publication: Publish) -> Api {
    let supervisor = &state.supervisor;
    let _write = supervisor
        .reload_gate
        .try_lock()
        .map_err(|_| error(StatusCode::CONFLICT, "客户端正在变更配置，请稍后重试"))?;
    let path = supervisor
        .startup
        .provider_store_file
        .as_deref()
        .ok_or_else(disabled)?;
    if !supervisor.allow.borrow().contains(&publication.edit.target) {
        return Err(error(StatusCode::FORBIDDEN, "目标不在本地启用许可内"));
    }
    let mut document = provider_store::read_document(path)
        .await
        .map_err(unavailable)?;
    let key = publication.path.clone();
    let same = document.mappings.get(&key).is_some_and(|record| {
        record.publication.expected_revision == publication.expected_revision
            && record.publication.edit == publication.edit
    });
    if !same {
        if document.mappings.len() >= 128 && !document.mappings.contains_key(&key) {
            return Err(error(StatusCode::CONFLICT, "本地映射记录已达上限"));
        }
        document.mappings.insert(
            key.clone(),
            LocalPublication {
                publication,
                revision: None,
            },
        );
        provider_store::stage_document(path, &document)
            .await
            .map_err(unavailable)?
            .commit()
            .await
            .map_err(unavailable)?;
    }
    let record = document
        .mappings
        .get(&key)
        .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "本地映射记录缺失"))?;
    let identity = supervisor.identity.borrow().clone();
    let revision = mapping_source::publish(
        &supervisor.startup.endpoint,
        &identity,
        record.publication.clone(),
    )
    .await
    .map_err(unavailable)?
    .map_err(rejected)?;
    let record = document
        .mappings
        .get_mut(&key)
        .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "本地映射记录缺失"))?;
    if record.publication.expected_revision.checked_add(1) != Some(revision) {
        return Err(error(StatusCode::BAD_GATEWAY, "网关返回的映射版本无效"));
    }
    record.revision = Some(revision);
    let response = view(record);
    provider_store::stage_document(path, &document)
        .await
        .map_err(unavailable)?
        .commit()
        .await
        .map_err(unavailable)?;
    Ok(Json(response))
}

fn view(record: &LocalPublication) -> serde_json::Value {
    json!({
        "path": record.publication.path, "request_id": record.publication.request_id,
        "expected_revision": record.publication.expected_revision.to_string(),
        "applied_revision": record.revision.map(|revision| revision.to_string()),
        "label": record.publication.edit.label, "target": record.publication.edit.target,
    })
}

fn rejected(reason: Rejection) -> ApiError {
    match reason {
        Rejection::Forbidden => error(StatusCode::FORBIDDEN, "平台未向本设备授权此映射或目标"),
        Rejection::Conflict => error(StatusCode::CONFLICT, "平台映射版本已变化，请读取最新版本"),
        Rejection::Invalid => error(StatusCode::BAD_REQUEST, "网关拒绝无效映射配置"),
        Rejection::Unavailable => error(StatusCode::SERVICE_UNAVAILABLE, "网关暂无法确认映射发布"),
    }
}

fn disabled() -> ApiError {
    error(StatusCode::CONFLICT, "配置未启用本地提供端存储")
}

fn unavailable(cause: anyhow::Error) -> ApiError {
    tracing::debug!(%cause, "本地映射发布暂不可用");
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "本地存储或网关暂无法确认映射发布",
    )
}

fn error(status: StatusCode, message: &'static str) -> ApiError {
    (status, Json(json!({ "error": message })))
}
