//! 连接活动日志查询接口，统一提供映射和安全组两个查询入口。

use crate::{Api, ApiError, auth, failure};
use axum::{
    Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashMap, net::IpAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{
    Database,
    activity::{ActivityFilter, ActivityLog, ActivityPage},
};
use uuid::Uuid;

/// 注册活动日志和安全组活动日志查询路由。
pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/history/activity", get(list))
        .route("/api/v1/history/activities", get(list))
        .route("/api/v1/history/activity/{id}", get(detail))
        .route("/api/v1/security-groups/{id}/activity", get(list_for_group))
        .route(
            "/api/v1/security-groups/{id}/activities",
            get(list_for_group),
        )
        .route(
            "/api/v1/activity/settings",
            get(retention).put(save_retention),
        )
}

#[derive(Debug, Deserialize)]
struct ActivityQuery {
    source_ip: Option<String>,
    #[serde(alias = "source_cidr", alias = "ip")]
    cidr: Option<String>,
    from: Option<i64>,
    #[serde(alias = "until")]
    to: Option<i64>,
    security_action: Option<String>,
    status: Option<String>,
    mapping_path: Option<String>,
    endpoint_id: Option<String>,
    route_mode: Option<String>,
    security_group_id: Option<String>,
    page: Option<i64>,
    page_size: Option<i64>,
}

impl ActivityQuery {
    fn filter(
        &self,
        owner: Option<&str>,
        group: Option<String>,
    ) -> Result<(ActivityFilter, i64, i64), ApiError> {
        let page = self.page.unwrap_or(1);
        let page_size = crate::list_page_size(self.page_size);
        if !(1..=2_147_483_647).contains(&page) || !(1..=100).contains(&page_size) {
            return Err(ApiError(StatusCode::BAD_REQUEST, "活动日志分页参数无效"));
        }
        if self.from.is_some_and(|value| value < 0)
            || self.to.is_some_and(|value| value <= 0)
            || self.from.zip(self.to).is_some_and(|(from, to)| from >= to)
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "活动日志时间范围无效"));
        }
        let source_ip = normalize_ip(self.source_ip.as_deref())?;
        let cidr = self.cidr.as_deref().map(normalize_cidr).transpose()?;
        if self
            .security_action
            .as_deref()
            .is_some_and(|value| !matches!(value, "allow" | "deny"))
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "安全动作无效"));
        }
        if self
            .status
            .as_deref()
            .is_some_and(|value| value.len() > 16 || value.is_empty())
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "活动状态无效"));
        }
        if self
            .mapping_path
            .as_deref()
            .is_some_and(|value| value.len() > 128)
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "映射路径过长"));
        }
        if self
            .endpoint_id
            .as_deref()
            .is_some_and(|value| value.is_empty() || value.len() > 36 || Uuid::parse_str(value).is_err())
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "Endpoint 编号无效"));
        }
        let route_mode = self
            .route_mode
            .as_deref()
            .map(|value| match value {
                "endpoint_direct" | "server_relay" => Ok(value.to_owned()),
                "unreported" => Ok(String::new()),
                _ => Err(ApiError(StatusCode::BAD_REQUEST, "Endpoint 路径状态无效")),
            })
            .transpose()?;
        Ok((
            ActivityFilter {
                owner: owner.map(str::to_owned),
                id: None,
                mapping_path: self.mapping_path.clone(),
                endpoint_id: self.endpoint_id.clone(),
                route_mode,
                source_ip,
                source_cidr: cidr,
                security_action: self.security_action.clone(),
                status: self.status.clone(),
                from_ms: self.from,
                to_ms: self.to,
                security_group_id: group.or_else(|| self.security_group_id.clone()),
            },
            page,
            page_size,
        ))
    }
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ActivityQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    let (filter, page, page_size) = query.filter(owner, None)?;
    let mut page = state
        .db
        .activity_logs(&filter, page, page_size)
        .await
        .map_err(failure)?;
    enrich_activity_labels(&state.db, &mut page.items)
        .await
        .map_err(failure)?;
    Ok(Json(activity_response(page)))
}

async fn list_for_group(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<ActivityQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    let (filter, page, page_size) = query.filter(owner, Some(id))?;
    let mut page = state
        .db
        .activity_logs(&filter, page, page_size)
        .await
        .map_err(failure)?;
    enrich_activity_labels(&state.db, &mut page.items)
        .await
        .map_err(failure)?;
    Ok(Json(activity_response(page)))
}

fn activity_response(page: ActivityPage) -> serde_json::Value {
    let items = page.items;
    json!({
        "rows": items.clone(),
        "items": items,
        "total": page.total,
        "page": page.page,
        "page_size": page.page_size,
        "has_more": page.page.saturating_mul(page.page_size) < page.total,
    })
}

async fn detail(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let mut row = state
        .db
        .activity_log(&id)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "活动日志不存在"))?;
    if account.role != "admin" && row.owner != account.username {
        return Err(ApiError(StatusCode::NOT_FOUND, "活动日志不存在"));
    }
    enrich_activity_labels(&state.db, std::slice::from_mut(&mut row))
        .await
        .map_err(failure)?;
    Ok(Json(json!(row)))
}

/// 为历史活动补全过去未保存的穿透业务名称，避免页面回退显示路径标识。
async fn enrich_activity_labels(db: &Database, rows: &mut [ActivityLog]) -> anyhow::Result<()> {
    let mut labels = HashMap::<(String, String), Option<String>>::new();
    let mut clients = HashMap::<String, HashMap<String, String>>::new();
    let endpoint_labels = db
        .endpoint_nodes()
        .await?
        .into_iter()
        .map(|endpoint| (endpoint.id, endpoint.name))
        .collect::<HashMap<_, _>>();
    for row in rows.iter_mut().filter(|row| row.mapping_label.is_empty()) {
        let key = (row.owner.clone(), row.mapping_path.clone());
        let label = match labels.get(&key) {
            Some(label) => label.clone(),
            None => {
                let label = activity_mapping_label(db, row).await?;
                labels.insert(key, label.clone());
                label
            }
        };
        if let Some(label) = label.filter(|value| !value.is_empty()) {
            row.mapping_label = label;
        }
    }
    for row in rows.iter_mut() {
        if !row.endpoint_id.is_empty() {
            row.endpoint_label = endpoint_labels
                .get(&row.endpoint_id)
                .cloned()
                .unwrap_or_default();
        }
        if row.provider_label.is_empty() && !row.provider.is_empty() {
            row.provider_label =
                activity_client_label(db, &mut clients, &row.owner, &row.provider).await?;
        }
        if row.visitor_label.is_empty() && !row.visitor.is_empty() {
            row.visitor_label =
                activity_client_label(db, &mut clients, &row.owner, &row.visitor).await?;
        }
    }
    Ok(())
}

/// 按账号缓存客户端名称，避免活动分页中每条记录重复查询客户端目录。
async fn activity_client_label(
    db: &Database,
    clients: &mut HashMap<String, HashMap<String, String>>,
    owner: &str,
    client_id: &str,
) -> anyhow::Result<String> {
    if client_id == tunnel_storage::SERVER_PROVIDER {
        return Ok("服务器直连".to_owned());
    }
    if !clients.contains_key(owner) {
        let labels = db
            .clients(owner)
            .await?
            .into_iter()
            .map(|client| (client.id, client.label))
            .collect();
        clients.insert(owner.to_owned(), labels);
    }
    Ok(clients
        .get(owner)
        .and_then(|labels| labels.get(client_id))
        .cloned()
        .unwrap_or_default())
}

/// 按活动记录的业务类型读取当前名称，删除后的业务允许继续保留空值。
async fn activity_mapping_label(
    db: &Database,
    row: &ActivityLog,
) -> anyhow::Result<Option<String>> {
    if row.public_route == "public" {
        if let Some(id) = row.mapping_path.strip_prefix("/_xigexb/public/") {
            return Ok(db
                .public_route(&row.owner, id)
                .await?
                .map(|route| route.config.label));
        }
    }
    Ok(db
        .mapping(&row.owner, &row.mapping_path)
        .await?
        .map(|mapping| mapping.label))
}

#[derive(Debug, Deserialize)]
struct RetentionInput {
    retention_days: u16,
}

async fn retention(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Read).await?;
    let days = state.db.activity_retention_days().await.map_err(failure)?;
    Ok(Json(
        json!({"retention_days": days, "unit": "day", "default_days": 30}),
    ))
}

async fn save_retention(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<RetentionInput>,
) -> Api {
    crate::write_guard(&headers)?;
    auth(&state, &headers, Permission::Maintenance).await?;
    let days = state
        .db
        .save_activity_retention_days(input.retention_days)
        .await
        .map_err(failure)?;
    Ok(Json(json!({"retention_days": days, "unit": "day"})))
}

fn normalize_ip(value: Option<&str>) -> Result<Option<String>, ApiError> {
    value
        .map(|value| {
            value
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "来源 IP 无效"))
        })
        .transpose()
}

fn normalize_cidr(value: &str) -> Result<String, ApiError> {
    let (address, prefix) = value
        .split_once('/')
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "CIDR 格式无效"))?;
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "CIDR 地址无效"))?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "CIDR 前缀无效"))?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(ApiError(StatusCode::BAD_REQUEST, "CIDR 前缀超出范围"));
    }
    Ok(format!("{address}/{prefix}"))
}
