//! 管理域名和上传的公网 TLS 证书，写接口仅返回公开元数据。
use super::{Api, ApiError, auth, failure, write_guard};
use crate::acme::IssuedCertificate;
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State as AppState, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::validate_uploaded_certificate;
use tunnel_session::State;
use tunnel_storage::{
    DeviceKeyCipher, DomainCertificate, DomainCertificateMaterial, PublicDomain, PublicKind,
    normalize_public_domain,
};
use zeroize::Zeroizing;
static CERTIFICATE_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
mod deletion;
mod downloads;
pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .merge(downloads::router())
        .route("/api/v1/public-domains", get(list).post(create))
        .route(
            "/api/v1/public-domains/delete",
            post(deletion::remove_batch),
        )
        .route(
            "/api/v1/public-domains/{host}",
            put(update).delete(deletion::remove),
        )
        .route(
            "/api/v1/public-domains/{host}/certificate",
            put(upload_certificate)
                .delete(delete_certificate)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainInput {
    host: String,
    owner: Option<String>,
    certificate_id: Option<String>,
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    Ok(Json(json!(
        state.db.public_domains(owner).await.map_err(failure)?
    )))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<DomainInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let owner = input.owner.as_deref().unwrap_or(&account.username);
    if account.role != "admin" && owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权使用指定账号"));
    }
    let _guard = state.mapping_gate.write().await;
    let mut domain = state
        .db
        .create_public_domain(&input.host, owner)
        .await
        .map_err(failure)?;
    if let Some(id) = input.certificate_id.as_deref() {
        if !state
            .db
            .bind_public_certificate_domain(id, &domain.host, &domain.owner, false)
            .await
            .map_err(failure)?
        {
            let _ = state.db.delete_public_domain(&domain.host).await;
            return Err(ApiError(
                StatusCode::CONFLICT,
                "证书不存在、账号不一致或域名已被占用",
            ));
        }
        domain.certificate_id = Some(id.to_owned());
    }
    if input.certificate_id.is_some() {
        domain = state
            .db
            .public_domain(&domain.host)
            .await
            .map_err(failure)?
            .ok_or(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "读取新建域名失败",
            ))?;
    }
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &domain.host, "create", "public_domain");
    Ok(Json(json!(domain)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(input): Json<DomainInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let previous = registered_domain(&state, &host).await?;
    if account.role != "admin" && previous.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权修改该域名"));
    }
    let new_host = normalize_public_domain(&input.host).map_err(failure)?;
    let owner = input.owner.unwrap_or_else(|| previous.owner.clone());
    if account.role != "admin" && owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权转移到指定账号"));
    }
    if new_host == previous.host && owner == previous.owner {
        if input.certificate_id != previous.certificate_id {
            let changed = match input.certificate_id.as_deref() {
                Some(id) => state
                    .db
                    .bind_public_certificate_domain(id, &previous.host, &previous.owner, false)
                    .await
                    .map_err(failure)?,
                None => state
                    .db
                    .unbind_public_certificate_domain(&previous.host, &previous.owner)
                    .await
                    .map_err(failure)?,
            };
            if input.certificate_id.is_some() && !changed {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "证书不存在、账号不一致或域名已被占用",
                ));
            }
            state.domain_certificates_changed.send_replace(());
        }
        let domain = state
            .db
            .public_domain(&previous.host)
            .await
            .map_err(failure)?
            .ok_or(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "读取更新后的域名失败",
            ))?;
        return Ok(Json(json!(domain)));
    }
    if previous.certificate.is_some()
        || state
            .db
            .public_domain_in_use(&previous.host)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "请先移除域名关联的证书、路由和穿透入口",
        ));
    }
    if let Some(id) = input.certificate_id.as_deref()
        && !state
            .db
            .public_certificate_owner(id, &owner)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::CONFLICT, "证书不存在或账号不一致"));
    }
    if !state
        .db
        .update_public_domain(
            &previous,
            &new_host,
            &owner,
            input.certificate_id.as_deref(),
        )
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "域名记录已变化、账号不存在或续签正在执行",
        ));
    }
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &new_host, "update", "public_domain");
    let domain = state
        .db
        .public_domain(&new_host)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "读取更新后的域名失败",
        ))?;
    Ok(Json(json!(domain)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateInput {
    certificate_pem: String,
    private_key_pem: Zeroizing<String>,
}

async fn upload_certificate(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    payload: Result<Json<CertificateInput>, JsonRejection>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    // 解析错误可能包含刚提交的证书或私钥，统一只返回固定提示。
    let Json(input) =
        payload.map_err(|error| ApiError(error.status(), "证书材料格式或长度无效"))?;
    let domain = registered_domain(&state, &host).await?;
    if account.role != "admin" && domain.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权上传该域名的证书"));
    }
    let hosts = if let Some(certificate_id) = domain.certificate_id.as_deref() {
        state
            .db
            .public_certificate_domain_hosts(certificate_id, &domain.owner)
            .await
            .map_err(failure)?
    } else {
        vec![domain.host.clone()]
    };
    let mut members = Vec::with_capacity(hosts.len());
    for host in hosts {
        let (certificate, material) = prepare_certificate(
            Arc::clone(&cipher),
            domain.owner.clone(),
            host.clone(),
            IssuedCertificate {
                certificate_pem: input.certificate_pem.clone(),
                private_key_pem: input.private_key_pem.clone(),
                suggested_renewal_at: None,
            },
        )
        .await?;
        members.push((host, certificate, material));
    }
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .put_domain_certificates(&domain.owner, domain.certificate_id.as_deref(), &members)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::CONFLICT, "域名记录已变化"));
    }
    state.domain_certificates_changed.send_replace(());
    state.history.operation(
        &account.username,
        &domain.host,
        "upload",
        "public_domain_certificate",
    );
    Ok(Json(json!(members[0].1)))
}

async fn prepare_certificate(
    cipher: Arc<DeviceKeyCipher>,
    owner: String,
    host: String,
    input: IssuedCertificate,
) -> Result<(DomainCertificate, DomainCertificateMaterial), ApiError> {
    let slot = CERTIFICATE_SLOTS
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "证书校验繁忙，请稍后重试"))?;
    tokio::task::spawn_blocking(move || build_certificate(slot, &cipher, &owner, &host, input))
        .await
        .map_err(failure)?
}

fn build_certificate(
    _slot: tokio::sync::SemaphorePermit<'_>,
    cipher: &DeviceKeyCipher,
    owner: &str,
    host: &str,
    input: IssuedCertificate,
) -> Result<(DomainCertificate, DomainCertificateMaterial), ApiError> {
    let (fingerprint, expires_at) = validate_uploaded_certificate(
        host,
        input.certificate_pem.as_bytes(),
        input.private_key_pem.as_bytes(),
    )
    .map_err(|error| {
        tracing::debug!(%error, "拒绝无效的公网证书材料");
        ApiError(
            StatusCode::BAD_REQUEST,
            "证书格式、有效期、域名、签发链或私钥无效",
        )
    })?;
    let sealed_key = cipher
        .seal_domain_key(owner, host, &fingerprint, &input.private_key_pem)
        .map_err(failure)?;
    Ok((
        DomainCertificate {
            resource_id: DomainCertificate::resource_id(host),
            fingerprint,
            expires_at,
            uploaded_at: tunnel_pki::now(),
        },
        DomainCertificateMaterial {
            certificate_pem: input.certificate_pem,
            sealed_key,
        },
    ))
}

async fn delete_certificate(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let domain = registered_domain(&state, &host).await?;
    if account.role != "admin" && domain.owner != account.username {
        return Err(ApiError(StatusCode::FORBIDDEN, "无权删除该域名的证书"));
    }
    let paths: Vec<_> = if domain.certificate.is_some() {
        state
            .db
            .public_routes_for_host(&domain.host, PublicKind::Wss)
            .await
            .map_err(failure)?
            .iter()
            .map(|route| route.runtime_path())
            .collect()
    } else {
        Vec::new()
    };
    let deleted = state
        .db
        .delete_domain_certificate(&domain.host, &domain.owner)
        .await
        .map_err(failure)?;
    if deleted {
        state.domain_certificates_changed.send_replace(());
        state
            .stop_routes(&domain.owner, paths.iter().map(String::as_str))
            .await;
        state.history.operation(
            &account.username,
            &domain.host,
            "delete",
            "public_domain_certificate",
        );
    }
    Ok(Json(json!({"deleted": deleted})))
}

pub async fn registered_domain(state: &State, host: &str) -> Result<PublicDomain, ApiError> {
    state
        .db
        .public_domain(host)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "域名不存在"))
}
