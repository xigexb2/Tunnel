//! 查询和修改本地提供端许可，不改动服务端映射

use super::{Api, ApiState, Applied, api::ApiError, authenticate, bad_config};
use crate::config::{
    self, StoreProposal,
    provider_store::{self, Source, TargetInput},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

type Address = Result<Path<SocketAddr>, PathRejection>;

pub(super) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/provider/targets", get(list).post(create))
        .route(
            "/api/v1/provider/targets/{target}",
            get(detail).put(update).patch(toggle).delete(delete),
        )
        .layer(DefaultBodyLimit::max(1024))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Toggle {
    enabled: bool,
}

enum Change {
    Create(TargetInput),
    Update(SocketAddr, TargetInput),
    Toggle(SocketAddr, bool),
    Delete(SocketAddr),
}

async fn list(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    let applied = state.supervisor.applied.lock().await;
    Ok(Json(json!({
        "revision": applied.revision,
        "store_enabled": state.supervisor.startup.provider_store_file.is_some(),
        "targets": applied.targets.values().collect::<Vec<_>>(),
    })))
}

async fn detail(State(state): State<ApiState>, headers: HeaderMap, address: Address) -> Api {
    authenticate(&state, &headers)?;
    let address = parse_address(address)?;
    read(&state, address).await
}

async fn create(
    State(state): State<ApiState>,
    headers: HeaderMap,
    input: Result<Json<TargetInput>, JsonRejection>,
) -> Api {
    authenticate(&state, &headers)?;
    submit(state, Change::Create(body(input)?)).await
}

async fn update(
    State(state): State<ApiState>,
    headers: HeaderMap,
    address: Address,
    input: Result<Json<TargetInput>, JsonRejection>,
) -> Api {
    authenticate(&state, &headers)?;
    submit(state, Change::Update(parse_address(address)?, body(input)?)).await
}

async fn toggle(
    State(state): State<ApiState>,
    headers: HeaderMap,
    address: Address,
    input: Result<Json<Toggle>, JsonRejection>,
) -> Api {
    authenticate(&state, &headers)?;
    submit(
        state,
        Change::Toggle(parse_address(address)?, body(input)?.enabled),
    )
    .await
}

async fn delete(State(state): State<ApiState>, headers: HeaderMap, address: Address) -> Api {
    authenticate(&state, &headers)?;
    submit(state, Change::Delete(parse_address(address)?)).await
}

fn parse_address(address: Address) -> Result<SocketAddr, ApiError> {
    address
        .map(|Path(address)| address)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "提供端目标地址无效"))
}

fn body<T>(input: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    input.map(|Json(value)| value).map_err(|rejection| {
        error(
            rejection.status(),
            "提供端目标请求体必须为有效且不超过 1 KiB 的 JSON",
        )
    })
}

async fn read(state: &ApiState, address: SocketAddr) -> Api {
    let applied = state.supervisor.applied.lock().await;
    let target = applied.targets.get(&address).ok_or_else(not_found)?;
    Ok(Json(
        json!({ "revision": applied.revision, "target": target }),
    ))
}

async fn submit(state: ApiState, change: Change) -> Api {
    // 请求断开时继续完成已受理的写操作，使磁盘与已应用快照一并推进
    tokio::spawn(async move { apply(state, change).await })
        .await
        .map_err(|error| unavailable(error.into()))?
}

async fn apply(state: ApiState, change: Change) -> Api {
    let supervisor = &state.supervisor;
    let _write = supervisor
        .reload_gate
        .try_lock()
        .map_err(|_| error(StatusCode::CONFLICT, "客户端正在变更配置，请稍后重试"))?;
    let store = supervisor
        .startup
        .provider_store_file
        .as_ref()
        .ok_or_else(|| error(StatusCode::CONFLICT, "配置未启用本地提供端目标存储"))?;
    let (current, entries, target) = {
        let applied = supervisor.applied.lock().await;
        let current = applied.provider_entries.clone();
        let mut entries = current.clone();
        let target = edit(&applied, &mut entries, change)?;
        (current, entries, target)
    };
    if provider_store::read(store).await.map_err(unavailable)? != current {
        return Err(error(
            StatusCode::CONFLICT,
            "本地提供端目标存储已变化，请先重载",
        ));
    }
    let candidate = config::read_with_store(
        &supervisor.file,
        supervisor.admin_token_file.as_deref(),
        StoreProposal::ProviderTargets(&entries),
    )
    .await
    .map_err(bad_config)?;
    {
        let applied = supervisor.applied.lock().await;
        let file_targets = applied
            .targets
            .values()
            .filter(|target| target.source != Source::Store);
        if candidate.startup != supervisor.startup
            || candidate.visitors != applied.visitors
            || candidate.store_entries != applied.store_entries
            || candidate
                .targets
                .values()
                .filter(|target| target.source != Source::Store)
                .ne(file_targets)
        {
            return Err(error(StatusCode::CONFLICT, "客户端配置已变化，请先重载"));
        }
    }
    let persist = if entries == current {
        None
    } else {
        Some(
            provider_store::stage(store, &entries)
                .await
                .map_err(unavailable)?,
        )
    };
    let revision = supervisor
        .apply(candidate, persist)
        .await
        .map_err(bad_config)?;
    if let Some(target) = target {
        read(&state, target).await
    } else {
        Ok(Json(json!({ "revision": revision, "deleted": true })))
    }
}

fn edit(
    applied: &Applied,
    entries: &mut Vec<TargetInput>,
    change: Change,
) -> Result<Option<SocketAddr>, ApiError> {
    let editable_index = |target| {
        let existing = applied.targets.get(&target).ok_or_else(not_found)?;
        if existing.source != Source::Store {
            return Err(error(
                StatusCode::CONFLICT,
                "配置文件或插件声明的提供端目标为只读",
            ));
        }
        entries
            .iter()
            .position(|entry| entry.target == target)
            .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "提供端目标存储记录缺失"))
    };
    match change {
        Change::Create(input) => {
            if applied.targets.contains_key(&input.target) {
                return Err(error(StatusCode::CONFLICT, "提供端目标已存在"));
            }
            entries.push(input);
            Ok(Some(input.target))
        }
        Change::Update(target, input) => {
            let index = editable_index(target)?;
            if target != input.target && applied.targets.contains_key(&input.target) {
                return Err(error(StatusCode::CONFLICT, "提供端目标已存在"));
            }
            entries[index] = input;
            Ok(Some(input.target))
        }
        Change::Toggle(target, enabled) => {
            let index = editable_index(target)?;
            entries[index].enabled = enabled;
            Ok(Some(target))
        }
        Change::Delete(target) => {
            let index = editable_index(target)?;
            entries.remove(index);
            Ok(None)
        }
    }
}

fn not_found() -> ApiError {
    error(StatusCode::NOT_FOUND, "提供端目标不存在")
}

fn error(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({ "error": message })))
}

fn unavailable(cause: anyhow::Error) -> ApiError {
    tracing::error!(%cause, "本地提供端目标存储操作失败");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "本地提供端目标存储不可用",
    )
}
