//! 在取得写锁前校验证书是否覆盖目标域名，事务提交前再次核对指纹。

use super::{
    ApiError, CERTIFICATE_SLOTS, DomainCertificate, DomainCertificateMaterial, State, StatusCode,
    failure, validate_uploaded_certificate,
};
use std::sync::Arc;

pub(in crate::public_ingress) async fn prepare_binding(
    state: &State,
    id: Option<&str>,
    host: &str,
    owner: &str,
) -> Result<Option<(DomainCertificate, DomainCertificateMaterial)>, ApiError> {
    let Some(id) = id else {
        return Ok(None);
    };
    // 仅未选择证书时允许跳过校验。签发清单和证书名称都不能证明当前证书已覆盖域名。
    let (expected, scope, material) = state
        .db
        .public_certificate_material(id, owner)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "所选SSL证书暂无可用材料，请先签发、更换证书或清空关联",
        ))?;
    let cipher = Arc::clone(state.domain_key_cipher.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "服务端未启用证书私钥保护",
    ))?);
    let host = host.to_owned();
    let owner = owner.to_owned();
    let slot = CERTIFICATE_SLOTS
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "证书校验繁忙，请稍后重试"))?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let key = cipher
            .open_domain_key(&owner, &scope, &expected, &material.sealed_key)
            .map_err(failure)?;
        let (fingerprint, expires_at) =
            validate_uploaded_certificate(&host, material.certificate_pem.as_bytes(), &key)
                .map_err(|_| {
                    ApiError(
                        StatusCode::BAD_REQUEST,
                        "所选SSL证书未覆盖该域名或证书无效，请更换证书或清空关联",
                    )
                })?;
        if fingerprint != expected {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "证书材料已变化，请刷新后重试",
            ));
        }
        let sealed_key = cipher
            .seal_domain_key(
                &owner,
                &host,
                &fingerprint,
                std::str::from_utf8(&key).map_err(failure)?,
            )
            .map_err(failure)?;
        Ok(Some((
            DomainCertificate {
                resource_id: DomainCertificate::resource_id(&host),
                fingerprint,
                expires_at,
                uploaded_at: tunnel_pki::now(),
            },
            DomainCertificateMaterial {
                certificate_pem: material.certificate_pem,
                sealed_key,
            },
        )))
    })
    .await
    .map_err(failure)?
}
