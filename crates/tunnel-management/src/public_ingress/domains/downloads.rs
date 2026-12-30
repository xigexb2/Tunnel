//! 管理员按域名和指定代次下载业务文件，历史代次不参与在线证书选择。

use super::{Api, ApiError, auth, failure, registered_domain, write_guard};
use crate::{
    accounts::totp::{SensitiveProof, confirm_sensitive},
    credential_input::{CredentialJson, Password},
};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State as AppState},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{DeviceKeyCipher, DomainCertificateMaterial, normalize_public_domain};
use zeroize::Zeroizing;

const CHANGED: ApiError = ApiError(
    StatusCode::CONFLICT,
    "证书已更换或历史记录已移除，请刷新后重试",
);

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/public-domains/{host}/certificate/history",
            get(history).delete(clear_history),
        )
        .route(
            "/api/v1/public-domain-certificates/fullchain",
            post(fullchain),
        )
        .route(
            "/api/v1/public-domain-certificates/private-key",
            post(private_key),
        )
        .layer(DefaultBodyLimit::max(8192))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    host: String,
    fingerprint: String,
    #[serde(default)]
    historical: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRequest {
    host: String,
    fingerprint: String,
    #[serde(default)]
    historical: bool,
    password: Option<Password>,
    code: Option<Password>,
}

async fn history(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    let _guard = state.mapping_gate.read().await;
    auth(&state, &headers, Permission::Accounts).await?;
    let domain = registered_domain(&state, &host).await?;
    let rows = state
        .db
        .domain_certificate_history(&domain.host, &domain.owner)
        .await
        .map_err(failure)?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistorySelection {
    fingerprints: Vec<String>,
}

async fn clear_history(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(input): Json<HistorySelection>,
) -> Api {
    write_guard(&headers)?;
    let actor = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let domain = registered_domain(&state, &host).await?;
    if actor.role != "admin" && actor.username != domain.owner {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权清理该域名的历史证书"));
    }
    if !state
        .db
        .delete_detached_certificate_history(&domain.host, &domain.owner, &input.fingerprints)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "当前证书或历史记录已变化，请刷新后重新确认",
        ));
    }
    state.history.operation(
        &actor.username,
        &domain.host,
        "delete",
        "public_domain_certificate_history",
    );
    Ok(Json(json!({"deleted":true})))
}

async fn fullchain(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(selection): Json<Selection>,
) -> Result<Response, ApiError> {
    download(&state, &headers, selection, None).await
}

async fn private_key(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<PrivateRequest>,
) -> Result<Response, ApiError> {
    let proof = SensitiveProof {
        password: input.password,
        code: input.code,
    };
    let selection = Selection {
        host: input.host,
        fingerprint: input.fingerprint,
        historical: input.historical,
    };
    download(&state, &headers, selection, Some((&cipher, proof))).await
}

/// 单独验证每次私钥导出，密码散列期间不持有业务配置锁。
async fn download(
    state: &Arc<State>,
    headers: &HeaderMap,
    mut selection: Selection,
    secret: Option<(&DeviceKeyCipher, SensitiveProof)>,
) -> Result<Response, ApiError> {
    write_guard(headers)?;
    let actor = auth(state, headers, Permission::Accounts).await?;
    selection.host = normalize_public_domain(&selection.host).map_err(failure)?;
    let action = match (secret.is_some(), selection.historical) {
        (true, true) => "download_historical_private_key",
        (true, false) => "download_domain_private_key",
        (false, true) => "download_historical_fullchain",
        (false, false) => "download_domain_fullchain",
    };
    let result = async {
        let cipher = if let Some((cipher, proof)) = secret {
            let permit =
                state.login_gate.clone().try_acquire_owned().map_err(|_| {
                    ApiError(StatusCode::TOO_MANY_REQUESTS, "身份验证繁忙，请稍后重试")
                })?;
            let verify_state = Arc::clone(state);
            let account = actor.clone();
            tokio::spawn(async move {
                let _permit = permit;
                confirm_sensitive(&verify_state, &account, proof).await
            })
            .await
            .map_err(failure)??;
            Some(cipher)
        } else {
            None
        };
        let _guard = state.mapping_gate.read().await;
        let current = auth(state, headers, Permission::Accounts).await?;
        if actor.username != current.username || actor.revision != current.revision {
            return Err(ApiError(StatusCode::CONFLICT, "账号已更新，请重新验证身份"));
        }
        let domain = registered_domain(state, &selection.host).await?;
        let material = if selection.historical {
            state
                .db
                .historical_domain_certificate_material(
                    &domain.host,
                    &domain.owner,
                    &selection.fingerprint,
                )
                .await
        } else {
            let metadata = domain
                .certificate
                .ok_or(ApiError(StatusCode::NOT_FOUND, "当前域名尚未绑定证书"))?;
            if metadata.fingerprint != selection.fingerprint {
                return Err(CHANGED);
            }
            state
                .db
                .domain_certificate_material(&domain.host, &domain.owner, &selection.fingerprint)
                .await
        }
        .map_err(failure)?
        .ok_or(CHANGED)?;
        attachment(cipher, &domain.owner, &selection, material)
    }
    .await;
    state.history.operation(
        &actor.username,
        &selection.host,
        action,
        if result.is_ok() { "success" } else { "failed" },
    );
    result
}

/// 保持私钥缓冲区的唯一所有权，最后一个响应引用释放时清零。
struct PrivatePem(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for PrivatePem {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

fn attachment(
    cipher: Option<&DeviceKeyCipher>,
    owner: &str,
    selection: &Selection,
    material: DomainCertificateMaterial,
) -> Result<Response, ApiError> {
    let (disposition, body) = if let Some(cipher) = cipher {
        let key = cipher
            .open_domain_key(
                owner,
                &selection.host,
                &selection.fingerprint,
                &material.sealed_key,
            )
            .map_err(failure)?;
        (
            "attachment; filename=\"privkey.key\"",
            Bytes::from_owner(PrivatePem(key)),
        )
    } else {
        (
            "attachment; filename=\"fullchain.pem\"",
            Bytes::from(material.certificate_pem),
        )
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response())
}
