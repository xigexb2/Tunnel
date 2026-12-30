//! 手动证书在独立资源中上传，校验所有已绑定域名后一次发布。

use super::super::domains::CERTIFICATE_SLOTS;
use super::{Api, ApiError, AppState, Arc, HeaderMap, Json, Path, Permission, State, StatusCode};
use super::{auth, failure, json, verify::check_names, write_guard};
use axum::{Extension, extract::rejection::JsonRejection};
use serde::Deserialize;
use tunnel_gateway::{business_key_algorithm, validate_uploaded_certificate};
use tunnel_storage::{
    CertificateAcmeMaterial, DeviceKeyCipher, DomainCertificate, DomainCertificateMaterial,
    normalize_public_domain,
};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use zeroize::Zeroizing;

const INVALID: ApiError = ApiError(
    StatusCode::BAD_REQUEST,
    "证书格式、有效期、签发链或私钥无效",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UploadInput {
    certificate_pem: String,
    private_key_pem: Zeroizing<String>,
    revision: i64,
}

pub(super) async fn upload(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<UploadInput>, JsonRejection>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    // 反序列化错误可能含有私钥原文，不能回显或写入日志。
    let Json(input) = payload.map_err(|e| ApiError(e.status(), "证书材料格式或长度无效"))?;
    let revision = input.revision;
    if revision < 1
        || input.certificate_pem.len() > 48 * 1024
        || input.private_key_pem.len() > 16 * 1024
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "证书版本或材料长度无效"));
    }
    let owner = state
        .db
        .public_certificate_owner_by_id(&id)
        .await
        .map_err(failure)?
        .filter(|owner| account.role == "admin" || *owner == account.username)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "SSL证书不存在"))?;
    if state
        .db
        .public_certificate_source(&id, &owner)
        .await
        .map_err(failure)?
        .as_deref()
        != Some("manual")
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "自动签发的SSL证书不能手动上传",
        ));
    }
    let slot = CERTIFICATE_SLOTS
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "证书校验繁忙，请稍后重试"))?;
    let hosts = state
        .db
        .public_certificate_domain_hosts(&id, &owner)
        .await
        .map_err(failure)?;
    let material = tokio::task::spawn_blocking({
        let owner = owner.clone();
        let id = id.clone();
        move || {
            let _slot = slot;
            prepare(&cipher, &owner, id, hosts, input)
        }
    })
    .await
    .map_err(failure)??;

    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .upload_public_certificate_material(&id, &owner, revision, &material)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "证书版本或域名关联已变化，请刷新后重试",
        ));
    }
    state.domain_certificates_changed.send_replace(());
    state
        .history
        .operation(&account.username, &id, "upload", "public_certificate");
    Ok(Json(json!({
        "id":id,
        "fingerprint":material.certificate.fingerprint,
        "expires_at":material.certificate.expires_at
    })))
}

/// 未绑定域名时，以叶证书自身的 DNS 名称校验证书链，不能拿资源名称充当域名。
fn leaf_host(chain: &str) -> Result<String, ApiError> {
    let certs = tunnel_pki::public_certificates(chain).map_err(|_| INVALID)?;
    let (_, leaf) = parse_x509_certificate(certs.first().ok_or(INVALID)?).map_err(|_| INVALID)?;
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    san.value
        .general_names
        .iter()
        .find_map(|name| match name {
            GeneralName::DNSName(dns) => normalize_public_domain(dns).ok(),
            _ => None,
        })
        .ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "叶证书缺少可用的 DNS 域名",
        ))
}

fn prepare(
    cipher: &DeviceKeyCipher,
    owner: &str,
    id: String,
    hosts: Vec<String>,
    input: UploadInput,
) -> Result<CertificateAcmeMaterial, ApiError> {
    let chain = &input.certificate_pem;
    let key = &input.private_key_pem;
    let host = leaf_host(chain)?;
    let (fingerprint, expires_at) =
        validate_uploaded_certificate(&host, chain.as_bytes(), key.as_bytes())
            .map_err(|_| INVALID)?;
    let algorithm = business_key_algorithm(key).map_err(|_| INVALID)?;
    if !hosts.is_empty()
        && check_names(chain, &hosts)
            .map_err(|_| INVALID)?
            .iter()
            .any(|item| !item.matched)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "新证书未覆盖全部关联域名，已保留原证书",
        ));
    }
    let uploaded_at = tunnel_pki::now();
    let seal = |scope: &str, resource_id: String| -> Result<_, ApiError> {
        let sealed_key = cipher
            .seal_domain_key(owner, scope, &fingerprint, key)
            .map_err(failure)?;
        Ok((
            DomainCertificate {
                resource_id,
                fingerprint: fingerprint.clone(),
                expires_at,
                uploaded_at,
            },
            DomainCertificateMaterial {
                certificate_pem: chain.clone(),
                sealed_key,
            },
        ))
    };
    let (certificate, material) = seal(&format!("resource:{id}"), id)?;
    let mut members = Vec::with_capacity(hosts.len());
    for host in hosts {
        let (summary, copy) = seal(&host, DomainCertificate::resource_id(&host))?;
        members.push((host, summary, copy));
    }
    Ok(CertificateAcmeMaterial {
        certificate,
        material,
        algorithm,
        members,
    })
}
