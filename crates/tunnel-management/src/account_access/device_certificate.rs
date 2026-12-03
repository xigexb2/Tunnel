//! 下载客户端部署证书前验证当前账号密码，并短时复用同一登录会话的验证。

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
use serde::Deserialize;
use tokio::sync::Semaphore;
use tunnel_authorization::Permission;
use tunnel_pki::fingerprint;
use tunnel_session::State;
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;

use super::{confirm_password, rate_limited};
use crate::{
    ApiError, MqttDeploymentProfiles,
    accounts::{auth, session, session_account},
    credential_input::{Password, RotationJson, invalid},
    failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};

mod archive;

pub(super) const PATH: &str = "/api/v1/clients/{id}/certificate";
const VERIFICATION_PERIOD: Duration = Duration::from_secs(5 * 60);
static MQTT_EXPORT_GATE: Semaphore = Semaphore::const_new(8);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Download {
    password: Option<Password>,
}

pub(super) async fn download(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    Extension(permissions): Extension<RolePermissions>,
    profiles: Option<Extension<MqttDeploymentProfiles>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    RotationJson(input, encrypted): RotationJson<Download>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "下载客户端证书需要登录管理后台",
        ));
    }
    let session_id = fingerprint(session(&headers).ok_or_else(session_expired)?.as_bytes());
    let actor = session_account(&state, &headers).await?;
    let verified = if let Some(password) = input.password {
        if !encrypted {
            return Err(invalid());
        }
        let permit = state
            .login_gate
            .clone()
            .try_acquire_owned()
            .map_err(rate_limited)?;
        let password_hash = actor.password;
        tokio::spawn(async move {
            let _permit = permit;
            confirm_password(password_hash, password, None).await
        })
        .await
        .map_err(failure)??;
        true
    } else {
        false
    };
    // 验证密码期间不阻塞账号状态变更，发送证书前重新检查授权。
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
        if verified {
            active.certificate_download_until =
                Some((now + VERIFICATION_PERIOD).min(active.expires));
        } else if active
            .certificate_download_until
            .is_none_or(|until| until <= now)
        {
            return Err(ApiError(
                StatusCode::PRECONDITION_REQUIRED,
                "请先验证当前账号密码",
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
    let mut deployment = Vec::new();
    if let Some(access) = state
        .db
        .client_mqtt_access(&device.to_string())
        .await
        .map_err(failure)?
    {
        if access.owner != owner.username {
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
    session_account(&state, &headers).await?;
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
