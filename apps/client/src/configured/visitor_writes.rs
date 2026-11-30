//! 管理本地存储拥有的访问者，通过统一的配置校验提交监听变更

use super::{Api, ApiState, authenticate, bad_config, visitors};
use crate::config::{self, StoreProposal, VisitorInput, VisitorSource, visitor_store};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

type ApiError = (StatusCode, Json<Value>);
type Name = Result<Path<String>, PathRejection>;

pub(super) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/visitors", get(visitors::list).post(create))
        .route(
            "/api/v1/visitors/{name}",
            get(visitors::detail)
                .put(update)
                .patch(toggle)
                .delete(delete),
        )
        .layer(DefaultBodyLimit::max(8 * 1024))
}

enum Change {
    Create(VisitorInput),
    Update(String, VisitorInput),
    Toggle(String, bool),
    Delete(String),
}

impl Change {
    fn name(&self) -> &str {
        match self {
            Self::Create(visitor) => &visitor.name,
            Self::Update(name, _) | Self::Toggle(name, _) | Self::Delete(name) => name,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Toggle {
    enabled: bool,
}

async fn create(
    State(state): State<ApiState>,
    headers: HeaderMap,
    input: Result<Json<VisitorInput>, JsonRejection>,
) -> Api {
    authenticate(&state, &headers)?;
    submit(state, Change::Create(body(input)?)).await
}

async fn update(
    State(state): State<ApiState>,
    headers: HeaderMap,
    name: Name,
    input: Result<Json<VisitorInput>, JsonRejection>,
) -> Api {
    authenticate(&state, &headers)?;
    let name = visitors::visitor_name(name)?;
    let visitor = body(input)?;
    if name != visitor.name {
        return Err(error(StatusCode::BAD_REQUEST, "访问者名称不可修改"));
    }
    submit(state, Change::Update(name, visitor)).await
}

async fn toggle(
    State(state): State<ApiState>,
    headers: HeaderMap,
    name: Name,
    input: Result<Json<Toggle>, JsonRejection>,
) -> Api {
    authenticate(&state, &headers)?;
    submit(
        state,
        Change::Toggle(visitors::visitor_name(name)?, body(input)?.enabled),
    )
    .await
}

async fn delete(State(state): State<ApiState>, headers: HeaderMap, name: Name) -> Api {
    authenticate(&state, &headers)?;
    submit(state, Change::Delete(visitors::visitor_name(name)?)).await
}

fn body<T>(input: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    input.map(|Json(value)| value).map_err(|rejection| {
        let status = rejection.status();
        error(status, "访问者请求体必须为有效且不超过 8 KiB 的 JSON")
    })
}

async fn submit(state: ApiState, change: Change) -> Api {
    // HTTP 连接断开后仍完成已受理操作，避免持久化后丢失运行态发布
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
        .visitor_store_file
        .as_ref()
        .ok_or_else(|| error(StatusCode::CONFLICT, "配置未启用本地访问者存储"))?;
    let current_entries = {
        let applied = supervisor.applied.lock().await;
        let existing = applied
            .visitors
            .iter()
            .find(|visitor| visitor.name == change.name());
        if matches!(change, Change::Create(_)) {
            if existing.is_some() {
                return Err(error(StatusCode::CONFLICT, "访问者名称已存在"));
            }
        } else {
            let existing = existing.ok_or_else(|| error(StatusCode::NOT_FOUND, "访问者不存在"))?;
            if existing.source != VisitorSource::Store {
                return Err(error(StatusCode::CONFLICT, "配置文件声明的访问者为只读"));
            }
        }
        applied.store_entries.clone()
    };
    let mut entries = current_entries.clone();
    let name = change.name().to_owned();
    let deleting = matches!(change, Change::Delete(_));
    if let Change::Create(visitor) = change {
        entries.push(visitor);
    } else {
        let index = entries
            .iter()
            .position(|visitor| visitor.name == name)
            .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "访问者存储记录缺失"))?;
        match change {
            Change::Update(_, visitor) => entries[index] = visitor,
            Change::Toggle(_, enabled) => entries[index].enabled = enabled,
            Change::Delete(_) => {
                entries.remove(index);
            }
            Change::Create(_) => unreachable!("已处理新增访问者"),
        }
    }
    if visitor_store::read(store).await.map_err(unavailable)? != current_entries {
        return Err(error(
            StatusCode::CONFLICT,
            "本地访问者存储已变化，请先重载",
        ));
    }
    let candidate = config::read_with_store(
        &supervisor.file,
        supervisor.admin_token_file.as_deref(),
        StoreProposal::Visitors(&entries),
    )
    .await
    .map_err(bad_config)?;
    // 本地修改只推进存储拥有的访问者。配置文件上的其他变更须显式重载
    {
        let applied = supervisor.applied.lock().await;
        let file_visitors = applied
            .visitors
            .iter()
            .filter(|visitor| visitor.source != VisitorSource::Store);
        if candidate.startup != supervisor.startup
            || candidate.targets != applied.targets
            || candidate.provider_entries != applied.provider_entries
            || candidate
                .visitors
                .iter()
                .filter(|visitor| visitor.source != VisitorSource::Store)
                .ne(file_visitors)
        {
            return Err(error(StatusCode::CONFLICT, "客户端配置已变化，请先重载"));
        }
    }
    let persist = if entries == current_entries {
        None
    } else {
        Some(
            visitor_store::stage(store, &entries)
                .await
                .map_err(unavailable)?,
        )
    };
    let revision = supervisor
        .apply(candidate, persist)
        .await
        .map_err(bad_config)?;
    if deleting {
        Ok(Json(json!({ "revision": revision, "deleted": true })))
    } else {
        visitors::read(&state, &name).await
    }
}

fn error(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({ "error": message })))
}

fn unavailable(cause: anyhow::Error) -> ApiError {
    tracing::error!(%cause, "本地访问者存储操作失败");
    error(StatusCode::INTERNAL_SERVER_ERROR, "本地访问者存储不可用")
}
