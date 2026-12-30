//! MQTT 中继目录的分页查询、配置与授权变更。

use super::{
    MqttDeploymentProfiles, Profile,
    managed::{Form, InvalidProfile, PersistenceError},
};
use crate::{
    Api, ApiError, accounts,
    credential_input::{Envelope, decrypt_bounded},
    failure, write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use uuid::Uuid;

const MAX_CLEAR_BYTES: usize = 2 * 1024 * 1024;
const MAX_FORM_BYTES: usize = 3 * 1024 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Filters {
    search: String,
    page: Option<u32>,
    page_size: Option<u32>,
}

struct Input(Form);

impl<S: Send + Sync> FromRequest<S> for Input {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = request.into_parts();
        write_guard(&parts.headers)?;
        let Json(envelope) =
            Json::<Envelope>::from_request(Request::from_parts(parts.clone(), body), state)
                .await
                .map_err(|error| ApiError(error.status(), "请重新提交 MQTT 中继的加密配置"))?;
        decrypt_bounded(&parts, envelope, MAX_CLEAR_BYTES).map(Self)
    }
}

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/mqtt-relays", get(list).post(create))
        .route("/api/v1/mqtt-relays/{id}", put(update).delete(remove))
        .layer(DefaultBodyLimit::max(MAX_FORM_BYTES))
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(profiles): Extension<MqttDeploymentProfiles>,
    headers: HeaderMap,
    Query(filters): Query<Filters>,
) -> Api {
    let owner = accounts::auth(&state, &headers, Permission::Read).await?;
    let page = filters.page.unwrap_or(1);
    let page_size = crate::list_page_size(filters.page_size);
    if page == 0 || !(1..=100).contains(&page_size) || filters.search.len() > 400 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "MQTT 中继列表筛选条件无效",
        ));
    }
    let search = filters.search.trim().to_lowercase();
    let snapshot = profiles.snapshot();
    let visible: Vec<_> = snapshot
        .iter()
        .filter(|(id, profile)| {
            profile.owner == owner.username
                && (search.is_empty()
                    || id.contains(&search)
                    || profile.label.to_lowercase().contains(&search)
                    || profile.host.to_lowercase().contains(&search))
        })
        .collect();
    let offset = (u64::from(page - 1) * u64::from(page_size)).min(visible.len() as u64) as usize;
    let items: Vec<_> = visible
        .iter()
        .skip(offset)
        .take(page_size as usize)
        .map(|(id, profile)| {
            let mut row = describe(id, profile);
            let activity = profile.enabled.then(|| state.mqtt_runtime.relay_activity(id));
            row["activity"] = activity.map_or(Value::Null, |summary| {
                json!({
                    "online_devices": summary.online_devices,
                    "waiting_devices": summary.waiting_devices,
                    "connecting_devices": summary.connecting_devices,
                    "retrying_devices": summary.retrying_devices,
                    "observed_at": summary.observed_at,
                    "last_connected_at": summary.last_connected_at,
                    "last_failure": summary.last_failure.map(|(stage, at)| json!({ "stage": stage.as_str(), "at": at })),
                })
            });
            row
        })
        .collect();
    Ok(Json(
        json!({ "items": items, "total": visible.len(), "page": page, "page_size": page_size }),
    ))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(profiles): Extension<MqttDeploymentProfiles>,
    headers: HeaderMap,
    Input(form): Input,
) -> Api {
    let gate = state.mapping_gate.clone().write_owned().await;
    let owner = write_owner(&state, &headers).await?;
    let audit_owner = owner.clone();
    let id = Uuid::new_v4().to_string();
    let created = profiles
        .save(state.clone(), id.clone(), owner, Some(form), gate)
        .await
        .map_err(save_error)?
        .ok_or_else(missing)?;
    state
        .history
        .operation(&audit_owner, &id, "create", "mqtt_relay");
    Ok(Json(describe(&id, &created)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(profiles): Extension<MqttDeploymentProfiles>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Input(form): Input,
) -> Api {
    let gate = state.mapping_gate.clone().write_owned().await;
    let owner = write_owner(&state, &headers).await?;
    let audit_owner = owner.clone();
    let id = id.to_string();
    let current = managed_profile(&profiles, &id, &owner)?;
    if !form.preserves_access(&current)
        && state.db.mqtt_profile_in_use(&id).await.map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "该中继已绑定客户端，请保留现有认证方式和凭据引用",
        ));
    }
    let updated = profiles
        .save(state.clone(), id.clone(), owner, Some(form), gate)
        .await
        .map_err(save_error)?
        .ok_or_else(missing)?;
    state
        .history
        .operation(&audit_owner, &id, "update", "mqtt_relay");
    Ok(Json(describe(&id, &updated)))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    Extension(profiles): Extension<MqttDeploymentProfiles>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Api {
    let gate = state.mapping_gate.clone().write_owned().await;
    let owner = write_owner(&state, &headers).await?;
    let audit_owner = owner.clone();
    let id = id.to_string();
    managed_profile(&profiles, &id, &owner)?;
    if state.db.mqtt_profile_in_use(&id).await.map_err(failure)? {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "该中继已绑定客户端，请先解除客户端绑定",
        ));
    }
    profiles
        .save(state.clone(), id.clone(), owner, None, gate)
        .await
        .map_err(save_error)?;
    state
        .history
        .operation(&audit_owner, &id, "delete", "mqtt_relay");
    Ok(Json(json!({ "ok": true })))
}

async fn write_owner(state: &State, headers: &HeaderMap) -> Result<String, ApiError> {
    write_guard(headers)?;
    Ok(accounts::auth(state, headers, Permission::Accounts)
        .await?
        .username)
}

fn managed_profile(
    profiles: &MqttDeploymentProfiles,
    id: &str,
    owner: &str,
) -> Result<Arc<Profile>, ApiError> {
    let snapshot = profiles.snapshot();
    let profile = snapshot
        .get(id)
        .filter(|profile| profile.owner == owner)
        .ok_or_else(missing)?;
    if !profile.managed {
        return Err(ApiError(StatusCode::CONFLICT, "此中继来自服务器部署配置"));
    }
    Ok(profile.clone())
}

fn describe(id: &str, profile: &Profile) -> Value {
    let clients: Vec<_> = profile
        .clients
        .iter()
        .map(|(reference, credential)| {
            json!({ "ref": reference, "username": credential.username, "has_password": true,
                "has_tls_identity": credential.has_tls_identity })
        })
        .collect();
    json!({
        "id": id, "label": profile.label, "host": profile.host, "port": profile.port,
        "namespace": profile.namespace, "server_name": profile.server_name, "security": profile.security,
        "enabled": profile.enabled, "allow_shared": profile.allow_shared,
        "has_ca": profile.ca_pem.is_some() || profile.ca_inline.is_some(),
        "server": { "username": profile.server.username, "has_password": true,
            "has_tls_identity": profile.server.has_tls_identity }, "clients": clients,
        "source": if profile.managed { "managed" } else { "deployment" },
    })
}

fn missing() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "MQTT 中继不存在")
}

/// 区分数据库冲突、暂时不可写与用户可修正的配置错误。
fn save_error(error: anyhow::Error) -> ApiError {
    if let Some(invalid) = error.downcast_ref::<InvalidProfile>() {
        return ApiError(StatusCode::BAD_REQUEST, invalid.0);
    }
    if let Some(persistence) = error.downcast_ref::<PersistenceError>() {
        return match persistence {
            PersistenceError::Conflict => {
                ApiError(StatusCode::CONFLICT, "MQTT 中继配置已变化，请刷新后重试")
            }
            PersistenceError::Unavailable => {
                tracing::warn!(%error, "保存 MQTT 中继配置失败");
                ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "保存 MQTT 中继配置失败，请稍后重试",
                )
            }
        };
    }
    failure(error)
}
