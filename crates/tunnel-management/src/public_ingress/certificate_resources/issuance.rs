//! 独立证书签发配置、凭据校验和显式任务调度。

use super::{Api, ApiError, AppState, Arc, HeaderMap, Json, Path, Permission, State, StatusCode};
use super::{auth, failure, json, write_guard};
use crate::acme::{Availability, Credentials, valid_email};
use axum::Extension;
use serde::Deserialize;
use tunnel_storage::{AcmeOptions, DomainAcmeProvider};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IssuanceInput {
    domains: Vec<String>,
    provider: String,
    enabled: bool,
    email: String,
    dns_provider: Option<DomainAcmeProvider>,
    credentials: Option<Credentials>,
    revision: i64,
}

pub(super) async fn read_issuance(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let owner = owner(&state, &id).await?;
    let config = state
        .db
        .public_certificate_issuance(&id, &owner)
        .await
        .map_err(failure)?;
    Ok(Json(json!({ "config": config })))
}

pub(super) async fn save_issuance(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<IssuanceInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    if input.revision < 0 || !valid_email(input.email.trim()) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "签发版本或联系邮箱无效"));
    }
    let owner = owner(&state, &id).await?;
    let provider = input.provider.trim().to_ascii_lowercase();
    let dns_provider = input.dns_provider.map(DomainAcmeProvider::as_str);
    let method = match (provider.as_str(), input.dns_provider) {
        ("dns01", Some(dns)) => dns,
        ("http01", _) => DomainAcmeProvider::Http01,
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "请选择有效的签发方式和 DNS 服务商",
            ));
        }
    };
    let domains =
        AcmeOptions::normalize_certificate_domains(&input.domains, method).map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "请按顺序填写 1 到 100 个有效且不重复的域名，通配域名须使用 DNS-01",
            )
        })?;
    for hosts in domains.chunks(32) {
        if state
            .db
            .public_domain_candidates(hosts)
            .await
            .map_err(failure)?
            .iter()
            .any(|domain| domain.owner != owner)
        {
            return Err(ApiError(StatusCode::CONFLICT, "签发域名已由其他账号管理"));
        }
    }
    let sealed_credentials = match (provider.as_str(), input.dns_provider, input.credentials) {
        ("http01", None, credentials) => {
            if credentials.is_some_and(|value| !value.valid_for(DomainAcmeProvider::Http01)) {
                return Err(ApiError(StatusCode::BAD_REQUEST, "HTTP-01 不需要 DNS 凭据"));
            }
            Some(None)
        }
        ("http01", Some(_), _) => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "HTTP-01 不需要 DNS 服务商",
            ));
        }
        ("dns01", None | Some(DomainAcmeProvider::Http01), _) => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "DNS-01 需要指定 DNS 服务商",
            ));
        }
        ("dns01", Some(dns), Some(mut credentials)) => {
            credentials.normalize();
            if !credentials.valid_for(dns) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "请填写该 DNS 服务商要求的完整凭据",
                ));
            }
            let json = Zeroizing::new(serde_json::to_string(&credentials).map_err(failure)?);
            let cipher = state.domain_key_cipher.as_ref().ok_or(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "服务端未启用签发凭据保护",
            ))?;
            Some(Some(
                cipher
                    .seal_public_certificate_issuance_credentials(&owner, &id, &json)
                    .map_err(failure)?,
            ))
        }
        ("dns01", Some(_), None) => {
            // 仅同一服务商已有凭据时允许留空，写入时继续校验版本。
            let saved = state
                .db
                .public_certificate_issuance(&id, &owner)
                .await
                .map_err(failure)?;
            if !saved.is_some_and(|config| {
                config.provider == "dns01"
                    && config.credentials_configured
                    && config.dns_provider.as_deref() == dns_provider
            }) {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "首次配置或更换 DNS 服务商时必须填写完整凭据",
                ));
            }
            None
        }
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "签发验证方式无效")),
    };
    let sealed_credentials_ref = match &sealed_credentials {
        None => None,
        Some(None) => Some(None),
        Some(Some(value)) => Some(Some(value.as_str())),
    };
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .save_public_certificate_issuance(
            &id,
            &owner,
            &provider,
            input.enabled,
            input.email.trim(),
            dns_provider,
            sealed_credentials_ref,
            &domains,
            input.revision,
        )
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "签发配置或域名归属已变更，或签发正在执行，请刷新后重试",
        ));
    }
    state.history.operation(
        &account.username,
        &id,
        "update",
        "public_certificate_issuance",
    );
    let config = state
        .db
        .public_certificate_issuance(&id, &owner)
        .await
        .map_err(failure)?;
    Ok(Json(json!({ "config": config })))
}

async fn owner(state: &State, id: &str) -> Result<String, ApiError> {
    state
        .db
        .public_certificate_owner_by_id(id)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "SSL证书不存在"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunInput {
    revision: i64,
}

/// 显式提交已保存的版本，不接受执行时临时替换域名或凭据。
pub(super) async fn schedule(
    AppState(state): AppState<Arc<State>>,
    availability: Option<Extension<Availability>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<RunInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    if state.domain_key_cipher.is_none() || !availability.is_some_and(|Extension(value)| value.0) {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "服务端未启用 ACME 签发组件",
        ));
    }
    let _guard = state.mapping_gate.write().await;
    let owner = owner(&state, &id).await?;
    let config = state
        .db
        .public_certificate_issuance(&id, &owner)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::CONFLICT, "请先保存签发配置"))?;
    if config.domains.is_empty() || !config.enabled || config.revision != input.revision {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "请刷新后确认签发配置已启用并填写域名",
        ));
    }
    if !state
        .db
        .schedule_public_certificate_issuance(&id, &owner, input.revision, tunnel_pki::now())
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "配置已变更、正在签发或刚刚执行过，请刷新后重试",
        ));
    }
    state.history.operation(
        &account.username,
        &id,
        "schedule",
        "public_certificate_issuance",
    );
    let config = state
        .db
        .public_certificate_issuance(&id, &owner)
        .await
        .map_err(failure)?;
    Ok(Json(json!({"config":config})))
}
