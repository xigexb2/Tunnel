//! 管理账号内映射的双向总限速和逐连接限速，持久化后更新在途连接

use super::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_protocol::{
    bandwidth::{BandwidthLimits, ByteRate, DeviceBandwidthLimits},
    frame::MAX_UDP,
};
use tunnel_session::State;
use uuid::Uuid;

const MAX_BYTES_PER_SECOND: u64 = 1 << 40;
const MAX_BURST_BYTES: u64 = 16 << 20;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/mapping-bandwidth/{*path}", get(read).put(update))
        .route(
            "/api/v1/devices/{id}/bandwidth",
            get(read_device).put(update_device),
        )
}

async fn read_device(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let device = id.to_string();
    let _guard = state.mapping_gate.read().await;
    require_provider(&state, &account.username, &device).await?;
    let limits = state.db.device_bandwidth(&device).await.map_err(failure)?;
    Ok(Json(json!(limits)))
}

async fn update_device(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(limits): Json<DeviceBandwidthLimits>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    validate_rates([limits.ingress, limits.egress])?;
    let guard = state.mapping_gate.clone().write_owned().await;
    // 持久化和运行态发布一并完成，HTTP 请求断开不影响已接受的更新
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let device = id.to_string();
        require_provider(&state, owner, &device).await?;
        state
            .db
            .save_device_bandwidth(&device, limits)
            .await
            .map_err(failure)?;
        state.provider_bandwidth(&device).await.replace(limits);
        state
            .history
            .operation(owner, &device, "device_bw_saved", "success");
        Ok(Json(json!(limits)))
    })
    .await
    .map_err(failure)?
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let path = format!("/{path}");
    let _guard = state.mapping_gate.read().await;
    require_mapping(&state, &account.username, &path).await?;
    let limits = state
        .db
        .mapping_bandwidth(&account.username, &path)
        .await
        .map_err(failure)?;
    Ok(Json(json!(limits)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(limits): Json<BandwidthLimits>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let path = format!("/{path}");
    validate_rates([
        limits.ingress,
        limits.egress,
        limits.connection_ingress,
        limits.connection_egress,
    ])?;
    let guard = state.mapping_gate.clone().write_owned().await;
    // 一旦开始更新，即使 HTTP 请求取消也完成持久化和运行态发布。
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let mapping = require_mapping(&state, owner, &path).await?;
        if mapping.kind == "xtcp" && limits != BandwidthLimits::default() {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "XTCP 直连暂不支持带宽限速",
            ));
        }
        state
            .db
            .save_mapping_bandwidth(owner, &path, limits)
            .await
            .map_err(failure)?;
        state.update_route_bandwidth(owner, &path, limits).await;
        state
            .history
            .operation(owner, &path, "mapping_bw_saved", "success");
        Ok(Json(json!(limits)))
    })
    .await
    .map_err(failure)?
}

fn validate_rates(rates: impl IntoIterator<Item = Option<ByteRate>>) -> Result<(), ApiError> {
    for rate in rates.into_iter().flatten() {
        if rate.bytes_per_second.get() > MAX_BYTES_PER_SECOND
            || !(MAX_UDP as u64..=MAX_BURST_BYTES).contains(&rate.burst_bytes.get())
        {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "限速最大为 1 TiB/s，突发容量须介于 65,507 字节和 16 MiB 之间",
            ));
        }
    }
    Ok(())
}

async fn require_provider(state: &State, owner: &str, device: &str) -> Result<(), ApiError> {
    if state
        .db
        .owns_bandwidth_provider(owner, device)
        .await
        .map_err(failure)?
    {
        Ok(())
    } else {
        Err(ApiError(StatusCode::NOT_FOUND, "提供设备不存在"))
    }
}

async fn require_mapping(
    state: &State,
    owner: &str,
    path: &str,
) -> Result<tunnel_storage::Mapping, ApiError> {
    state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射不存在"))
}
