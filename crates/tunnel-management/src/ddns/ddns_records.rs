//! DDNS 手动记录管理接口。

use crate::{Api, ApiError, auth as account_auth, failure as api_failure, write_guard};
use axum::{
    Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_ddns::DdnsRecordValue;
use tunnel_session::State;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ManualRecordInput {
    /// 兼容旧版地址记录手动更新请求。
    #[serde(default)]
    address: Option<String>,
    /// 文本和地址记录的通用值。
    #[serde(default)]
    value: Option<DdnsRecordValue>,
}

/// 手动设置 DNS 记录，复用自动更新的并发检查和服务端调度流程。
pub(super) async fn manual_record(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<ManualRecordInput>,
) -> Api {
    write_guard(&headers)?;
    let account = account_auth(&state, &headers, Permission::Configure).await?;
    let row = state
        .db
        .ddns_task(&account.username, id)
        .await
        .map_err(api_failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "DDNS 任务不存在"))?;
    let value = if row.task.record_kind.is_address_record() {
        let raw = input
            .address
            .or_else(|| match input.value {
                Some(DdnsRecordValue::Address(address)) => Some(address.address.to_string()),
                _ => None,
            })
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "请提供公网地址"))?;
        DdnsRecordValue::Address(
            tunnel_ddns::normalize_address(&raw, row.task.record_type)
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "公网地址无效"))?,
        )
    } else {
        let value = input
            .value
            .or_else(|| {
                input.address.map(|value| DdnsRecordValue::Text {
                    record_type: row.task.record_kind,
                    value,
                })
            })
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "请提供 DNS 记录值"))?;
        value
            .validate(row.task.record_kind)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "DNS 记录值无效"))?;
        value
    };
    let mut next = row.state;
    if let DdnsRecordValue::Address(address) = &value {
        next.last_confirmed = Some(address.clone());
    } else {
        next.manual_value = Some(value);
        next.last_confirmed = None;
    }
    // 手动变更明确接管远端记录，避免把旧记录标识当作并发期望值。
    next.last_provider_record_id = None;
    next.pending_samples.clear();
    next.state = tunnel_ddns::DdnsState::Updating;
    next.next_attempt_at = None;
    next.failure_code = None;
    state
        .db
        .update_ddns_state(&account.username, id, &next, tunnel_pki::now())
        .await
        .map_err(api_failure)?;
    state
        .history
        .operation(&account.username, &id.to_string(), "update", "ddns_record");
    Ok(Json(json!({"accepted": true, "state": next})))
}
