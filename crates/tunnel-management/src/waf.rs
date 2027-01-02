//! WAF 规则库、作用域开关和运行状态持久化接口。

use crate::{Api, ApiError, auth, failure, write_guard};
use anyhow::Context;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;
use tunnel_waf::{Limits, WafBinding, WafCatalog, WafMode, WafRule};

mod client;
mod endpoint;

const WAF_RUNTIME_NAMESPACE: &str = "tunnel_waf";
const WAF_POLICY_RUNTIME_KEY: &str = "policy";
const LEGACY_RULE_ID: &str = "__legacy_global__";
const MAX_POLICY_REQUEST_BYTES: usize = 5 * 1024 * 1024;
const MAX_CATALOG_REQUEST_BYTES: usize = 20 * 1024 * 1024;
const MAX_RUNTIME_VALUE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    mode: WafMode,
    limits: Limits,
    seclang: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    management_enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogInput {
    enabled: bool,
    management_enabled: bool,
    mode: WafMode,
    limits: Limits,
    rules: Vec<WafRule>,
    bindings: Vec<WafBinding>,
    clients: std::collections::BTreeMap<String, bool>,
    #[serde(default)]
    endpoints: std::collections::BTreeMap<String, bool>,
    #[serde(default)]
    legacy_route_fallback: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyPolicyInput {
    mode: WafMode,
    limits: Limits,
    seclang: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    management_enabled: Option<bool>,
}

impl From<CatalogInput> for WafCatalog {
    fn from(input: CatalogInput) -> Self {
        Self {
            enabled: input.enabled,
            management_enabled: input.management_enabled,
            mode: input.mode,
            limits: input.limits,
            rules: input.rules,
            bindings: input.bindings,
            clients: input.clients,
            endpoints: input.endpoints,
            legacy_route_fallback: input.legacy_route_fallback.unwrap_or(false),
        }
    }
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/waf/policy",
            axum::routing::get(read)
                .put(update)
                .layer(DefaultBodyLimit::max(MAX_POLICY_REQUEST_BYTES)),
        )
        .route(
            "/api/v1/waf/catalog",
            axum::routing::get(read_catalog)
                .put(update_catalog)
                .layer(DefaultBodyLimit::max(MAX_CATALOG_REQUEST_BYTES)),
        )
        .route("/api/v1/waf/clients", axum::routing::get(read_clients))
        .route("/api/v1/waf/endpoints", axum::routing::get(read_endpoints))
        .route(
            "/api/v1/waf/clients/{id}",
            axum::routing::get(client::read)
                .put(client::update)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/v1/waf/endpoints/{id}",
            axum::routing::get(endpoint::read)
                .put(endpoint::update)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route("/api/v1/waf/routes", axum::routing::get(read_routes))
}

async fn read(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let _account = auth(&state, &headers, Permission::Read).await?;
    let catalog = current_catalog(&state);
    Ok(Json(json_policy(&catalog)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<PolicyInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    require_admin(&account)?;
    let _guard = state.waf_update_gate.lock().await;
    let mut catalog = current_catalog(&state);
    catalog.enabled = input.enabled.unwrap_or(catalog.enabled);
    catalog.management_enabled = input
        .management_enabled
        .unwrap_or(catalog.management_enabled);
    catalog.mode = input.mode;
    catalog.limits = input.limits;
    replace_legacy_global_rule(&mut catalog, input.seclang);
    save_catalog(
        &state,
        &account.username,
        catalog.clone(),
        "/waf/policy",
        "waf_policy_saved",
    )
    .await?;
    Ok(Json(json_policy(&catalog)))
}

async fn read_catalog(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    require_admin(&account)?;
    Ok(Json(json!(current_catalog(&state))))
}

async fn read_routes(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    require_admin(&account)?;
    let routes = state.db.public_routes_for_waf().await.map_err(failure)?;
    let truncated = routes.len() > 4096;
    let options = routes
        .into_iter()
        .take(4096)
        .map(|route| {
            json!({
                "id": route.id,
                "owner": route.owner,
                "label": route.config.label,
                "host": route.config.host,
                "kind": route.config.kind,
                "provider": route.config.provider,
                "enabled": route.config.enabled,
                "waf_enabled": route.config.waf_enabled,
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({ "routes": options, "truncated": truncated })))
}

async fn read_clients(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    require_admin(&account)?;
    let clients = state.db.clients_for_waf().await.map_err(failure)?;
    let truncated = clients.len() > 2048;
    Ok(Json(json!({
        "clients": clients.into_iter().take(2048).collect::<Vec<_>>(),
        "truncated": truncated,
    })))
}

async fn read_endpoints(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    require_admin(&account)?;
    let endpoints = state.db.endpoint_nodes().await.map_err(failure)?;
    Ok(Json(json!({
        "endpoints": endpoints.into_iter().take(256).collect::<Vec<_>>(),
    })))
}

async fn update_catalog(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<CatalogInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    require_admin(&account)?;
    let _guard = state.waf_update_gate.lock().await;
    let legacy_route_fallback = input.legacy_route_fallback;
    let mut catalog: WafCatalog = input.into();
    {
        // 客户端开关独立维护。全局页面可能在客户端变更前已打开，提交时以最新开关为准。
        let current = state
            .waf_catalog
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        catalog.legacy_route_fallback =
            legacy_route_fallback.unwrap_or(current.legacy_route_fallback);
        catalog.clients.clone_from(&current.clients);
        catalog.endpoints.clone_from(&current.endpoints);
        for binding in &catalog.bindings {
            if let tunnel_waf::WafScope::Client(id) = &binding.scope {
                catalog
                    .clients
                    .entry(id.clone())
                    .or_insert(catalog.legacy_route_fallback && catalog.enabled);
            }
        }
        for binding in &catalog.bindings {
            if let tunnel_waf::WafScope::Endpoint(id) = &binding.scope {
                catalog.endpoints.entry(id.clone()).or_insert(false);
            }
        }
    }
    save_catalog(
        &state,
        &account.username,
        catalog.clone(),
        "/waf/catalog",
        "waf_catalog_saved",
    )
    .await?;
    Ok(Json(json!(catalog)))
}

async fn save_catalog(
    state: &Arc<State>,
    actor: &str,
    catalog: WafCatalog,
    operation_path: &str,
    operation_name: &'static str,
) -> Result<(), ApiError> {
    if operation_path == "/waf/catalog"
        && !catalog.legacy_route_fallback
        && catalog.rules.iter().any(|rule| rule.id == LEGACY_RULE_ID)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "保留的旧版 WAF 规则标识只能由兼容策略维护",
        ));
    }
    let encoded = serde_json::to_vec(&catalog).map_err(|error| {
        tracing::error!(%error, "WAF 规则库编码失败");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "WAF 规则库持久化失败")
    })?;
    if encoded.len() > MAX_RUNTIME_VALUE_BYTES {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "WAF 规则库序列化后超过运行状态大小上限",
        ));
    }
    let endpoint_ids = catalog
        .bindings
        .iter()
        .filter_map(|binding| match &binding.scope {
            tunnel_waf::WafScope::Endpoint(id) => Some(id.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if !state
        .db
        .endpoint_nodes_exist(&endpoint_ids)
        .await
        .map_err(|error| {
            tracing::debug!(%error, "WAF Endpoint 作用域校验失败");
            ApiError(StatusCode::BAD_REQUEST, "WAF Endpoint 作用域不存在")
        })?
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "WAF Endpoint 作用域不存在",
        ));
    }
    state
        .validate_waf_catalog(&catalog)
        .await
        .map_err(|error| {
            tracing::debug!(%error, "WAF 规则库校验或编译失败");
            ApiError(StatusCode::BAD_REQUEST, "WAF 规则库无效")
        })?;
    state
        .db
        .set_runtime_value(WAF_RUNTIME_NAMESPACE, "catalog", &encoded)
        .await
        .map_err(|error| {
            tracing::error!(%error, "WAF 规则库写入运行状态失败");
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "WAF 规则库持久化失败")
        })?;
    state.replace_waf_catalog(catalog).map_err(|error| {
        tracing::error!(%error, "WAF 规则库替换失败");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "WAF 规则库替换失败")
    })?;
    state
        .history
        .operation(actor, operation_path, operation_name, "success");
    Ok(())
}

/// 从运行状态恢复当前规则库，兼容上一版的单策略记录。
pub async fn restore_waf_policy(state: &Arc<State>) -> anyhow::Result<()> {
    let saved_catalog = state
        .db
        .runtime_value(WAF_RUNTIME_NAMESPACE, "catalog")
        .await?;
    let saved_policy = state
        .db
        .runtime_value(WAF_RUNTIME_NAMESPACE, WAF_POLICY_RUNTIME_KEY)
        .await?;
    let (mut catalog, migrate_legacy) = match saved_catalog {
        Some(encoded) => (
            serde_json::from_slice(&encoded).context("解析 WAF 规则库失败")?,
            saved_policy.is_some(),
        ),
        None => {
            let Some(encoded) = saved_policy else {
                return Ok(());
            };
            let policy: LegacyPolicyInput =
                serde_json::from_slice(&encoded).context("解析旧 WAF 策略失败")?;
            let mut catalog = WafCatalog {
                enabled: policy.enabled.unwrap_or(true),
                management_enabled: policy.management_enabled.unwrap_or(false),
                mode: policy.mode,
                limits: policy.limits,
                legacy_route_fallback: policy.enabled.unwrap_or(true),
                ..WafCatalog::default()
            };
            replace_legacy_global_rule(&mut catalog, policy.seclang);
            (catalog, true)
        }
    };
    // 兼容已有 Endpoint 规则关联。旧版本没有独立开关，恢复时保留其原有生效语义。
    for binding in &catalog.bindings {
        if let tunnel_waf::WafScope::Endpoint(id) = &binding.scope {
            catalog.endpoints.entry(id.clone()).or_insert(true);
        }
    }
    state.validate_waf_catalog(&catalog).await?;
    if migrate_legacy {
        let encoded = serde_json::to_vec(&catalog).context("编码迁移后的 WAF 规则库失败")?;
        state
            .db
            .set_runtime_value(WAF_RUNTIME_NAMESPACE, "catalog", &encoded)
            .await
            .context("持久化迁移后的 WAF 规则库失败")?;
        state
            .db
            .remove_runtime_value(WAF_RUNTIME_NAMESPACE, WAF_POLICY_RUNTIME_KEY)
            .await
            .context("清理旧 WAF 策略失败")?;
        tracing::info!("已将 0.0.6 旧 WAF 策略迁移到规则库并清理旧运行状态记录");
    }
    state.replace_waf_catalog(catalog)?;
    Ok(())
}

fn current_catalog(state: &State) -> WafCatalog {
    state
        .waf_catalog
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn json_policy(catalog: &WafCatalog) -> serde_json::Value {
    let seclang = catalog
        .rules
        .iter()
        .find(|rule| rule.id == LEGACY_RULE_ID)
        .map_or_else(String::new, |rule| rule.seclang.clone());
    json!({
        "enabled": catalog.enabled,
        "management_enabled": catalog.management_enabled,
        "mode": catalog.mode,
        "limits": catalog.limits,
        "seclang": seclang
    })
}

fn replace_legacy_global_rule(catalog: &mut WafCatalog, seclang: String) {
    catalog.rules.retain(|rule| rule.id != LEGACY_RULE_ID);
    catalog
        .bindings
        .retain(|binding| binding.rule_id != LEGACY_RULE_ID);
    if seclang.trim().is_empty() {
        return;
    }
    catalog.rules.push(WafRule {
        id: LEGACY_RULE_ID.to_owned(),
        name: "Legacy global WAF policy".to_owned(),
        enabled: true,
        seclang,
    });
    catalog.bindings.push(WafBinding {
        rule_id: LEGACY_RULE_ID.to_owned(),
        scope: tunnel_waf::WafScope::Global,
        enabled: true,
    });
}

fn require_admin(account: &Account) -> Result<(), ApiError> {
    if account.role == "admin" {
        return Ok(());
    }
    Err(ApiError(
        StatusCode::FORBIDDEN,
        "只有管理员可以修改 WAF 规则库",
    ))
}
