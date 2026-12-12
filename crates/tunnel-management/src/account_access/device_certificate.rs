//! 下载客户端部署证书前二次验证，未配置双重验证的会话可短时复用密码验证

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Extension,
    extract::{Path, State as AppState},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use tokio::sync::Semaphore;
use tunnel_authorization::Permission;
use tunnel_pki::fingerprint;
use tunnel_session::State;
use tunnel_storage::{ClientCertificateBundle, DeviceKeyCipher, DeviceRotationError};
use uuid::Uuid;

use super::rate_limited;
use crate::{
    ApiError, MqttDeploymentProfiles,
    accounts::{
        auth, session, session_account,
        totp::{SensitiveProof, confirm_sensitive},
    },
    credential_input::{CredentialJson, RotationJson, invalid},
    failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};

pub(super) mod archive;

pub(super) const PATH: &str = "/api/v1/clients/{id}/certificate";
pub(super) const RECOVER_PATH: &str = "/api/v1/clients/{id}/certificate/recover";
const VERIFICATION_PERIOD: Duration = Duration::from_secs(5 * 60);
static MQTT_EXPORT_GATE: Semaphore = Semaphore::const_new(8);

pub(super) async fn download(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    profiles: Option<Extension<MqttDeploymentProfiles>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    RotationJson(input, encrypted): RotationJson<SensitiveProof>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let session_id = fingerprint(session(&headers).ok_or_else(session_expired)?.as_bytes());
    let actor = session_account(&state, &headers).await?;
    let two_factor = state
        .db
        .account_totp(&actor.username)
        .await
        .map_err(failure)?
        .is_some();
    let verified = if input.password.is_some() || input.code.is_some() {
        if !encrypted {
            return Err(invalid());
        }
        let permit = state
            .login_gate
            .clone()
            .try_acquire_owned()
            .map_err(rate_limited)?;
        let verify_state = Arc::clone(&state);
        let account = actor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            confirm_sensitive(&verify_state, &account, input).await
        })
        .await
        .map_err(failure)??;
        true
    } else {
        false
    };
    // 二次验证期间不阻塞账号状态变更，发送证书前复核授权和账号版本
    let _guard = state.mapping_gate.read().await;
    role_permissions::authorize(&permissions, &state, &headers, PATH, &Method::POST).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    {
        let now = Instant::now();
        let mut sessions = state.sessions.lock().await;
        let active = sessions
            .get_mut(&session_id)
            .filter(|item| {
                item.expires > now
                    && item.username == actor.username
                    && item.revision == actor.revision
            })
            .ok_or_else(session_expired)?;
        if verified && !two_factor {
            active.certificate_download_until =
                Some((now + VERIFICATION_PERIOD).min(active.expires));
        } else if !verified
            && (two_factor
                || active
                    .certificate_download_until
                    .is_none_or(|until| until <= now))
        {
            return Err(ApiError(
                StatusCode::PRECONDITION_REQUIRED,
                "请先验证当前账号身份",
            ));
        }
    }
    let bundle = state
        .db
        .download_client_certificate(
            &cipher,
            &state.issuer,
            &owner.username,
            &actor.username,
            device,
        )
        .await
        .map_err(issue_failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "该客户端没有可下载的证书"))?;
    response(&state, &owner.username, &headers, device, profiles, bundle).await
}

/// 过期恢复每次都要求重新验证账号，恢复包按设备原有接入方式交付。
pub(super) async fn recover(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    profiles: Option<Extension<MqttDeploymentProfiles>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    CredentialJson(input): CredentialJson<SensitiveProof>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    role_permissions::authorize(&permissions, &state, &headers, RECOVER_PATH, &Method::POST)
        .await?;
    let actor = session_account(&state, &headers).await?;
    {
        let permit = state
            .login_gate
            .clone()
            .try_acquire_owned()
            .map_err(rate_limited)?;
        let verify_state = Arc::clone(&state);
        let account = actor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            confirm_sensitive(&verify_state, &account, input).await
        })
        .await
        .map_err(failure)??;
    }
    let _guard = state.mapping_gate.read().await;
    role_permissions::authorize(&permissions, &state, &headers, RECOVER_PATH, &Method::POST)
        .await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    if owner.username != actor.username || owner.revision != actor.revision {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "当前账号已更新，请重新验证身份",
        ));
    }
    let bundle = state
        .db
        .recover_client_certificate(
            &cipher,
            &state.issuer,
            &owner.username,
            &actor.username,
            device,
        )
        .await
        .map_err(|error| match error {
            DeviceRotationError::Missing => ApiError(StatusCode::NOT_FOUND, "客户端不存在"),
            DeviceRotationError::Conflict(message) => ApiError(StatusCode::CONFLICT, message),
            DeviceRotationError::Storage(error) => issue_failure(error),
        })?;
    response(&state, &owner.username, &headers, device, profiles, bundle).await
}

async fn response(
    state: &State,
    owner: &str,
    headers: &HeaderMap,
    device: Uuid,
    profiles: Option<Extension<MqttDeploymentProfiles>>,
    bundle: ClientCertificateBundle,
) -> Result<Response, ApiError> {
    let mut deployment = Vec::new();
    if let Some(access) = state
        .db
        .client_mqtt_access(&device.to_string())
        .await
        .map_err(failure)?
    {
        if access.owner != owner {
            return Err(ApiError(StatusCode::NOT_FOUND, "客户端不存在"));
        }
        let profiles = profiles
            .ok_or(ApiError(StatusCode::CONFLICT, "服务端缺少 MQTT 接入配置"))?
            .0;
        let permit = MQTT_EXPORT_GATE.try_acquire().map_err(rate_limited)?;
        deployment = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            profiles.export(&access)
        })
        .await
        .map_err(failure)?
        .map_err(failure)?;
    }
    session_account(state, headers).await?;
    let mut response = (
        [(header::CONTENT_TYPE, "application/zip")],
        archive::encode(&bundle, &deployment).map_err(failure)?,
    )
        .into_response();
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"client-{device}.zip\""))
            .map_err(failure)?,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) fn issue_failure(error: anyhow::Error) -> ApiError {
    match error.downcast::<tokio::sync::TryAcquireError>() {
        Ok(error) => rate_limited(error),
        Err(error) => failure(error),
    }
}

fn session_expired() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, "请登录管理后台")
}
