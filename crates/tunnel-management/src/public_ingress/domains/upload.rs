//! 上传域名证书时独立保存资源密文，关联域名各自使用专属密钥作用域。

use super::{
    Api, ApiError, AppState, Arc, CERTIFICATE_SLOTS, DomainCertificate, DomainCertificateMaterial,
    HeaderMap, Json, Path, Permission, State, StatusCode, auth, failure, json, registered_domain,
    validate_uploaded_certificate, write_guard,
};
use crate::acme::IssuedCertificate;
use axum::{Extension, extract::rejection::JsonRejection};
use serde::Deserialize;
use tunnel_storage::DeviceKeyCipher;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CertificateInput {
    certificate_pem: String,
    private_key_pem: Zeroizing<String>,
}

pub(super) async fn upload_certificate(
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
    let Some((_, summary, _)) = members.iter().find(|(host, _, _)| *host == domain.host) else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "证书关联已变化，请刷新后重试",
        ));
    };
    let resource = if let Some(id) = domain.certificate_id.as_deref() {
        Some(DomainCertificateMaterial {
            certificate_pem: input.certificate_pem,
            sealed_key: cipher
                .seal_domain_key(
                    &domain.owner,
                    &format!("resource:{id}"),
                    &summary.fingerprint,
                    &input.private_key_pem,
                )
                .map_err(failure)?,
        })
    } else {
        None
    };
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .put_domain_certificates(
            &domain.owner,
            domain.certificate_id.as_deref(),
            &members,
            resource.as_ref(),
        )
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
    Ok(Json(json!(summary)))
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
