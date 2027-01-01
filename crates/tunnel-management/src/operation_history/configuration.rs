//! 管理会话只读取其授权范围内的配置生命周期。

use crate::{Api, ApiError, accounts::auth, failure};
use axum::{
    Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashMap, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::configuration_history::{
    ConfigurationEvent, HistoryFilter, Phase, ResourceKind,
};
use uuid::Uuid;

#[derive(Deserialize)]
pub(super) struct ConfigurationQuery {
    kind: Option<ResourceKind>,
    resource: Option<String>,
    endpoint: Option<String>,
    device: Option<String>,
    operation_id: Option<Uuid>,
    keyword: Option<String>,
    keyword_codes: Option<String>,
    phase: Option<Phase>,
    page: Option<i64>,
    page_size: Option<i64>,
}

pub(super) async fn history(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ConfigurationQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let page = query.page.unwrap_or(1);
    let page_size = crate::list_page_size(query.page_size);
    let keyword = query
        .keyword
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if !(1..=10_000).contains(&page)
        || !(1..=100).contains(&page_size)
        || query
            .resource
            .as_ref()
            .is_some_and(|value| value.len() > 128)
        || query
            .endpoint
            .as_ref()
            .is_some_and(|value| value.parse::<Uuid>().is_err())
        || query.device.as_ref().is_some_and(|value| value.len() > 36)
        || keyword.is_some_and(|value| value.len() > 384)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "配置历史查询参数无效"));
    }
    let operation_id = query.operation_id.map(|id| id.to_string());
    let codes = super::api::keyword_codes(query.keyword_codes.as_deref())?;
    if query.endpoint.is_some()
        && query
            .kind
            .is_some_and(|kind| kind != ResourceKind::Endpoint)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Endpoint 筛选不能与其他资源类型同时使用",
        ));
    }
    let kind = query
        .endpoint
        .as_ref()
        .map(|_| ResourceKind::Endpoint)
        .or(query.kind);
    let resource = query.endpoint.as_deref().or(query.resource.as_deref());
    let filter = HistoryFilter {
        owner: (account.role != "admin").then_some(account.username.as_str()),
        kind,
        resource,
        device: query.device.as_deref(),
        operation_id: operation_id.as_deref(),
        keyword,
        keyword_codes: &codes,
        phase: query.phase,
    };
    let mut history = state
        .db
        .configuration_history(filter, page, page_size)
        .await
        .map_err(failure)?;
    enrich_names(&state, &mut history.items)
        .await
        .map_err(failure)?;
    Ok(Json(json!(history)))
}

/// 为当前页批量解析资源和客户端名称，历史表仍只保存稳定标识。
async fn enrich_names(state: &State, events: &mut [ConfigurationEvent]) -> anyhow::Result<()> {
    let owners: Vec<String> = events
        .iter()
        .map(|event| event.owner.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut clients = HashMap::new();
    let mut mappings = HashMap::new();
    let mut routes = HashMap::new();
    for owner in owners {
        let (client_rows, mapping_rows, native_mapping_rows, route_rows, endpoint_rows) = tokio::try_join!(
            state.db.clients(&owner),
            state.db.mappings(&owner),
            state.db.native_mappings(&owner),
            state.db.public_routes(&owner),
            state.db.endpoint_nodes(),
        )?;
        for row in client_rows {
            clients.insert((owner.clone(), row.id), row.label);
        }
        for row in mapping_rows {
            mappings.insert((owner.clone(), row.path), row.label);
        }
        for row in native_mapping_rows {
            mappings.insert((owner.clone(), row.path), row.label);
        }
        for row in route_rows {
            routes.insert((owner.clone(), row.id), row.config.label);
        }
        for row in endpoint_rows {
            routes.insert(
                (owner.clone(), row.id),
                format!("{}（{}）", row.name, row.address),
            );
        }
    }
    for event in events {
        if !event.device.is_empty() {
            event.device_name = clients
                .get(&(event.owner.clone(), event.device.clone()))
                .cloned();
        }
        event.resource_name = match event.kind {
            ResourceKind::PublicRoute | ResourceKind::Endpoint => routes
                .get(&(event.owner.clone(), event.resource.clone()))
                .cloned(),
            ResourceKind::DeviceRuntime => clients
                .get(&(event.owner.clone(), event.resource.clone()))
                .cloned(),
            _ => mappings
                .get(&(event.owner.clone(), event.resource.clone()))
                .cloned(),
        };
    }
    Ok(())
}
