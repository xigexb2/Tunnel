//! 映射端口预留与发布前的授权复检。

use super::{ApiError, Mapping, NativeIngress, State, failure, port_error, relay};
use axum::http::StatusCode;
use tunnel_gateway::PortChange;

pub(super) async fn reserve(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    row: &Mapping,
) -> Result<PortChange, ApiError> {
    recheck_reservation(state, native, owner, row, None).await
}

/// 复查提供端归属和分配资格，消费可选的已有预留并返回后续提交所需的端口变更
pub(super) async fn recheck_reservation(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    row: &Mapping,
    reservation: Option<PortChange>,
) -> Result<PortChange, ApiError> {
    if row.enabled {
        relay::validate_mapping(state, owner, row).await?;
    }
    if row.port.is_some()
        && row.provider != tunnel_storage::SERVER_PROVIDER
        && !state
            .db
            .owns_native_client(owner, &row.provider)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号的提供端"));
    }
    if row.port.is_some()
        && !state
            .db
            .native_port_available(owner, row)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::CONFLICT, "该协议端口已分配"));
    }
    native
        .recheck_managed(state, owner, row, reservation)
        .await
        .map_err(port_error)
}
