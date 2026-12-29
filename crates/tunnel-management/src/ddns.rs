//! DDNS 任务管理接口，统一由服务端托管 DNS 更新。

use crate::{Api, ApiError, ClientIp, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_ddns::{
    AddressFamily, DdnsMode, DdnsRecordType, DdnsTask, DdnsTaskState, ProbeObservation,
    UpdateDecision,
};
use tunnel_session::State;
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;

mod ddns_records;

/// 同一网关允许并发创建任务，删除凭据时独占检查引用和删除操作。
#[derive(Clone, Default)]
struct CredentialGate(Arc<tokio::sync::RwLock<()>>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    client_id: Uuid,
    name: String,
    #[serde(default)]
    remark: String,
    #[serde(default)]
    mode: DdnsMode,
    provider: String,
    #[serde(default)]
    credential_id: Option<String>,
    zone: String,
    record_name: String,
    #[serde(default)]
    record_kind: DdnsRecordType,
    record_type: AddressFamily,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default = "default_interval")]
    interval_secs: u32,
    #[serde(default = "default_min_interval")]
    min_change_interval_secs: u32,
    #[serde(default = "default_confirm")]
    confirm_samples: u16,
    #[serde(default)]
    probe_urls: Vec<String>,
    #[serde(default)]
    client_fallback: bool,
    #[serde(default = "default_ttl")]
    ttl: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialInput {
    credential_id: String,
    provider: String,
    credentials: Value,
    #[serde(default)]
    revision: String,
}

fn default_enabled() -> bool {
    true
}
fn default_interval() -> u32 {
    300
}
fn default_min_interval() -> u32 {
    60
}
fn default_confirm() -> u16 {
    2
}
fn default_ttl() -> u32 {
    120
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/ddns/echo", get(echo))
        .route(
            "/api/v1/ddns/credentials",
            get(list_credentials).post(save_credential),
        )
        .route("/api/v1/ddns/credentials/{id}", delete(delete_credential))
        .route("/api/v1/ddns", get(list).post(create))
        .route("/api/v1/ddns/{id}", delete(remove))
        .route("/api/v1/ddns/{id}/record", put(ddns_records::manual_record))
        .route(
            "/api/v1/ddns/{id}/observations",
            axum::routing::post(observe),
        )
        .layer(Extension(CredentialGate::default()))
}

async fn list_credentials(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    Ok(Json(json!(
        state
            .db
            .ddns_credentials(&account.username)
            .await
            .map_err(failure)?
    )))
}

async fn save_credential(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Json(input): Json<CredentialInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let provider = input.provider.to_ascii_lowercase();
    if !matches!(
        provider.as_str(),
        "cloudflare"
            | "ali_dns"
            | "dnspod"
            | "route53"
            | "digitalocean"
            | "linode"
            | "vultr"
            | "godaddyv3"
            | "huaweicloud"
            | "baiducloud"
            | "porkbun"
            | "vercel"
            | "netlify"
            | "gandiv5"
            | "custom_webhook"
    ) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "不支持的 DNS 服务商"));
    }
    if !input
        .credentials
        .as_object()
        .is_some_and(|map| !map.is_empty())
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请填写 DNS 服务商凭据"));
    }
    let credentials = serde_json::to_string(&input.credentials)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "DNS 凭据格式无效"))?;
    let sealed = cipher
        .seal_ddns_credentials(&account.username, &input.credential_id, &credentials)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "DNS 凭据格式无效"))?;
    let revision = if input.revision.is_empty() {
        0
    } else {
        input
            .revision
            .parse::<i64>()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "DNS 凭据版本无效"))?
    };
    if !(0..i64::MAX).contains(&revision) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "DNS 凭据版本无效"));
    }
    let row = state
        .db
        .save_ddns_credential(
            &account.username,
            &input.credential_id,
            &provider,
            &sealed,
            revision,
            tunnel_pki::now(),
        )
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "DNS 凭据编号已存在或版本已变化，请刷新列表",
        ))?;
    Ok(Json(json!(row)))
}

async fn delete_credential(
    Extension(gate): Extension<CredentialGate>,
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = gate.0.write().await;
    if state
        .db
        .ddns_tasks(&account.username)
        .await
        .map_err(failure)?
        .iter()
        .any(|row| row.task.credential_id.as_deref() == Some(id.as_str()))
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "DNS 凭据仍被动态 DNS 任务引用，请先解除关联",
        ));
    }
    let deleted = state
        .db
        .delete_ddns_credential(&account.username, &id)
        .await
        .map_err(failure)?;
    if !deleted {
        return Err(ApiError(StatusCode::NOT_FOUND, "DNS 凭据不存在"));
    }
    Ok(Json(json!({"deleted": true})))
}

async fn echo(Extension(ClientIp(address)): Extension<ClientIp>) -> Json<serde_json::Value> {
    Json(json!({
        "address": address,
        "family": if address.is_ipv4() { "ipv4" } else { "ipv6" },
        "observed_at": tunnel_pki::now()
    }))
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    Ok(Json(json!(
        state
            .db
            .ddns_tasks(&account.username)
            .await
            .map_err(failure)?
    )))
}

async fn create(
    Extension(gate): Extension<CredentialGate>,
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<CreateInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if !state
        .db
        .owns_native_client(&account.username, &input.client_id.to_string())
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请选择本账号所属的客户端",
        ));
    }
    if input.mode != DdnsMode::ServerManaged || input.client_fallback {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "DDNS 仅支持服务端托管更新",
        ));
    }
    if input.record_kind.is_address_record() && input.probe_urls.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "至少配置一个 HTTPS 公网地址探测源",
        ));
    }
    let task = DdnsTask {
        id: Uuid::new_v4(),
        owner: account.username.clone(),
        client_id: input.client_id,
        name: input.name,
        remark: input.remark,
        mode: input.mode,
        provider: input.provider,
        credential_id: input.credential_id,
        zone: input.zone,
        record_name: input.record_name,
        record_kind: input.record_kind,
        record_type: input.record_type,
        enabled: input.enabled,
        interval_secs: input.interval_secs,
        min_change_interval_secs: input.min_change_interval_secs,
        confirm_samples: input.confirm_samples,
        revision: 1,
        probe_urls: input.probe_urls,
        client_fallback: input.client_fallback,
        ttl: input.ttl,
    };
    task.validate()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "DDNS 任务配置无效"))?;
    let _guard = gate.0.read().await;
    if let Some(id) = &task.credential_id {
        let credential = state
            .db
            .ddns_credential(&account.username, id)
            .await
            .map_err(failure)?;
        if !credential.is_some_and(|item| item.provider == task.provider) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "DNS 凭据不存在或服务商不匹配",
            ));
        }
    }
    let state_snapshot = DdnsTaskState::default();
    state
        .db
        .save_ddns_task(&account.username, &task, &state_snapshot, tunnel_pki::now())
        .await
        .map_err(failure)?;
    Ok(Json(json!({"task": task, "state": state_snapshot})))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if !state
        .db
        .delete_ddns_task(&account.username, id)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "DDNS 任务不存在"));
    }
    Ok(Json(json!({"deleted": true})))
}

async fn observe(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(observation): Json<ProbeObservation>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if observation.task_id != id {
        return Err(ApiError(StatusCode::BAD_REQUEST, "DDNS 任务标识不匹配"));
    }
    let now = tunnel_pki::now();
    let decision = state
        .db
        .observe_ddns(&account.username, &observation, now)
        .await
        .map_err(|error| {
            if error.to_string().contains("任务不存在") {
                ApiError(StatusCode::NOT_FOUND, "DDNS 任务不存在")
            } else {
                ApiError(StatusCode::BAD_REQUEST, "DDNS 观测结果无效")
            }
        })?;
    let response = match decision {
        UpdateDecision::IgnoreDuplicate => json!({"decision":"duplicate"}),
        UpdateDecision::IgnoreUnchanged => json!({"decision":"unchanged"}),
        UpdateDecision::WaitForConfirmation { samples } => {
            json!({"decision":"waiting_confirmation","samples":samples})
        }
        UpdateDecision::Conflict { current, observed } => {
            json!({"decision":"conflict","current":current,"observed":observed})
        }
        UpdateDecision::Update { address } => {
            let task = state
                .db
                .ddns_task(&account.username, id)
                .await
                .map_err(failure)?
                .ok_or(ApiError(StatusCode::NOT_FOUND, "DDNS 任务不存在"))?;
            json!({"decision":"update_required","address":address,"provider":task.task.provider,"zone":task.task.zone,"record_name":task.task.record_name,"ttl":task.task.ttl})
        }
    };
    Ok(Json(response))
}
