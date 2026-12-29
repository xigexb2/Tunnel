//! 只核对当前叶证书的域名覆盖范围，不查询 DNS、不触发签发、不解密私钥。

use super::{Api, ApiError, AppState, Arc, HeaderMap, Json, Path, Permission, State, StatusCode};
use super::{auth, failure, json, write_guard};
use anyhow::Context;
use axum::extract::rejection::JsonRejection;
use rustls::{client::verify_server_name, pki_types::ServerName, server::ParsedCertificate};
use serde::Deserialize;
use tokio::sync::Semaphore;
use tunnel_storage::normalize_public_domain;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

static VERIFY_SLOTS: Semaphore = Semaphore::const_new(4);
const INVALID: ApiError = ApiError(StatusCode::BAD_REQUEST, "请填写 1 到 100 个有效域名");
const MISSING: ApiError = ApiError(StatusCode::NOT_FOUND, "SSL证书不存在");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifyInput {
    domains: Vec<String>,
}

pub(super) async fn domains(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<VerifyInput>, JsonRejection>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Read).await?;
    let Json(input) = payload.map_err(|_| INVALID)?;
    if !(1..=100).contains(&input.domains.len()) {
        return Err(INVALID);
    }
    let mut names = Vec::with_capacity(input.domains.len());
    for raw in input.domains {
        let domain = normalize_public_domain(raw.trim()).map_err(|_| INVALID)?;
        let (_, tld) = domain.rsplit_once('.').ok_or(INVALID)?;
        if !tld.bytes().any(|b| b.is_ascii_alphabetic()) {
            return Err(INVALID);
        }
        names.push(domain);
    }
    let owner = state
        .db
        .public_certificate_owner_by_id(&id)
        .await
        .map_err(failure)?
        .filter(|owner| account.role == "admin" || *owner == account.username)
        .ok_or(MISSING)?;
    let slot = VERIFY_SLOTS
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "证书验证繁忙，请稍后重试"))?;
    let (fingerprint, _, material) = state
        .db
        .public_certificate_material(&id, &owner)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "暂无证书材料，请先签发或上传SSL证书",
        ))?;
    let items = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        check_names(&material.certificate_pem, &names)
    })
    .await
    .map_err(failure)?
    .map_err(|_| ApiError(StatusCode::CONFLICT, "无法解析当前SSL证书，请检查证书材料"))?;
    Ok(Json(json!({ "fingerprint": fingerprint, "items": items })))
}

#[derive(serde::Serialize)]
pub(super) struct DomainMatch {
    domain: String,
    pub(super) matched: bool,
    exact: bool,
}

/// 普通主机名遵循公网网关相同的 TLS 校验规则，显式通配域名只能匹配同名 SAN。
pub(super) fn check_names(chain: &str, domains: &[String]) -> anyhow::Result<Vec<DomainMatch>> {
    let certificates = tunnel_pki::public_certificates(chain)?;
    let leaf = certificates.first().context("缺少叶证书")?;
    let parsed = ParsedCertificate::try_from(leaf)?;
    let (_, cert) = parse_x509_certificate(leaf).map_err(|_| anyhow::anyhow!("叶证书解析失败"))?;
    let names = cert.subject_alternative_name()?.context("证书缺少 SAN")?;
    let mut items = Vec::with_capacity(domains.len());
    for domain in domains {
        let exact = names.value.general_names.iter().any(
            |name| matches!(name, GeneralName::DNSName(dns) if dns.eq_ignore_ascii_case(domain)),
        );
        let matched = if domain.starts_with("*.") {
            exact
        } else {
            let host = ServerName::try_from(domain.as_str())?;
            verify_server_name(&parsed, &host).is_ok()
        };
        items.push(DomainMatch {
            domain: domain.clone(),
            matched,
            exact,
        });
    }
    Ok(items)
}
