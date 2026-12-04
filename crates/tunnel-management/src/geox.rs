//! 个人空间管理员管理 GeoX 下载和更新。

use crate::{Api, ApiError, DownloadProxies, accounts, failure, projects, write_guard};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_geox::{GeoX, Settings};
use tunnel_session::State;
use tunnel_storage::Account;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/geox", get(read).put(save))
        .route("/api/v1/geox/update", post(update))
}

async fn admin(state: &State, headers: &HeaderMap, write: bool) -> Result<Account, ApiError> {
    if write {
        write_guard(headers)?;
    }
    if projects::requested(headers)?.is_some() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "请在个人空间管理 GeoX 数据",
        ));
    }
    let account = accounts::session_account(state, headers).await?;
    accounts::check_permission(account, Permission::Accounts)
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    Extension(geo): Extension<GeoX>,
    headers: HeaderMap,
) -> Api {
    admin(&state, &headers, false).await?;
    Ok(Json(json!(geo.view())))
}

async fn save(
    AppState(state): AppState<Arc<State>>,
    Extension(geo): Extension<GeoX>,
    Extension(proxies): Extension<DownloadProxies>,
    headers: HeaderMap,
    Json(settings): Json<Settings>,
) -> Api {
    let account = admin(&state, &headers, true).await?;
    if settings.update_interval_minutes < tunnel_geox::MIN_INTERVAL_MINUTES {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "更新时间不能少于 30 分钟",
        ));
    }
    settings
        .validate()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "请检查 HTTPS 下载地址或代理设置"))?;
    tokio::spawn(async move {
        let _guard = proxies.reference_lock().lock_owned().await;
        if let Some(proxy) = settings.proxy_id.as_deref() {
            let id = uuid::Uuid::parse_str(proxy)
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "请选择有效的下载代理"))?;
            if !proxies.contains(id).await {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "下载代理不存在，请重新选择",
                ));
            }
        }
        geo.save(settings).await.map_err(failure)?;
        state
            .history
            .operation(&account.username, "geox_settings", "update", "success");
        Ok(Json(json!(geo.view())))
    })
    .await
    .map_err(failure)?
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(geo): Extension<GeoX>,
    headers: HeaderMap,
) -> Api {
    let account = admin(&state, &headers, true).await?;
    if !geo.view().settings.enabled {
        return Err(ApiError(StatusCode::CONFLICT, "请先开启 GeoX 数据"));
    }
    if !geo.request_update() {
        return Err(ApiError(StatusCode::CONFLICT, "GeoX 数据正在更新，请稍候"));
    }
    state
        .history
        .operation(&account.username, "geox_data", "update", "queued");
    Ok(Json(json!(geo.view())))
}
