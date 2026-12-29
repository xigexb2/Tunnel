//! 保存域名 ACME 配置，在更新前验证签发范围及该机构需要的凭据。

use super::super::{AcmeEab, Availability, Credentials, secrets};
use super::{
    conflict, domain, internal, is_available, read_policy, response, unavailable, write_actor,
};
use crate::{Api, ApiError};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use std::{net::Ipv4Addr, sync::Arc};
use tunnel_pki::now;
use tunnel_session::State;
use tunnel_storage::{
    AcmeOptions, DomainAcmePolicyInput, DomainAcmeProvider, normalize_public_domain,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyInput {
    provider: DomainAcmeProvider,
    email: String,
    enabled: bool,
    #[serde(default = "default_renew_before_days")]
    renew_before_days: u16,
    revision: i64,
    credentials: Option<Credentials>,
    options: Option<AcmeOptions>,
    #[serde(default, deserialize_with = "secrets::present")]
    eab: Option<Option<AcmeEab>>,
    custom_private_key_pem: Option<Zeroizing<String>>,
}

fn default_renew_before_days() -> u16 {
    10
}

pub(super) async fn save(
    AppState(state): AppState<Arc<State>>,
    availability: Option<Extension<Availability>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    payload: Result<Json<PolicyInput>, JsonRejection>,
) -> Api {
    let actor = write_actor(&state, &headers).await?;
    let Json(mut input) =
        payload.map_err(|error| ApiError(error.status(), "签发参数格式或长度无效"))?;
    let available = is_available(&state, availability);
    if input.enabled && !available {
        return Err(unavailable());
    }
    if input.revision < 0 || !valid_email(&input.email) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "续签版本或联系邮箱无效"));
    }
    if !(1..=60).contains(&input.renew_before_days) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "提前续签天数需在 1–60 天内",
        ));
    }
    let domain = domain(&state, &host).await?;
    let dns_name = domain.host.strip_prefix("*.").unwrap_or(&domain.host);
    if !dns_name.contains('.') || dns_name.parse::<Ipv4Addr>().is_ok() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "ACME 续签需要使用已注册的 DNS 域名",
        ));
    }
    if input.provider == DomainAcmeProvider::Http01 && domain.host.starts_with("*.") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "通配域名必须使用 DNS-01 验证",
        ));
    }
    let existing = read_policy(&state, &domain).await?;
    if existing.as_ref().map_or(0, |policy| policy.revision) != input.revision {
        return Err(conflict());
    }
    let mut options = input.options.unwrap_or_else(|| {
        existing
            .as_ref()
            .map(|p| p.options.clone())
            .unwrap_or_default()
    });
    options
        .normalize_domains(&domain.host, input.provider)
        .map_err(|error| {
            let message = error.to_string();
            let message = if message.contains("同一注册域名") {
                "附加域名必须与主域名属于同一注册域名"
            } else {
                "最多申请 100 个不同域名，通配域名必须使用 DNS-01"
            };
            ApiError(StatusCode::BAD_REQUEST, message)
        })?;
    if !options.omit_common_name && domain.host.len() > 64 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "主域名超过 64 个字符时必须省略证书通用名称",
        ));
    }
    options
        .validate(input.provider)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "请检查密钥、签发机构和验证参数"))?;
    if let Some(credentials) = input.credentials.as_mut() {
        credentials.normalize();
    }
    let sealed_secrets = secrets::prepare(
        &state,
        &domain,
        existing.as_ref(),
        &options,
        input.eab,
        input.custom_private_key_pem,
    )
    .await?;
    let sealed = match input.credentials {
        // HTTP-01 不读取或保存 DNS 凭据，服务商切换时由写事务清除原密文。
        credentials if input.provider == DomainAcmeProvider::Http01 => {
            if credentials.is_some_and(|value| !value.valid_for(input.provider)) {
                return Err(ApiError(StatusCode::BAD_REQUEST, "HTTP-01 不接受 DNS 凭据"));
            }
            None
        }
        Some(credentials) if credentials.valid_for(input.provider) => {
            let cipher = state.domain_key_cipher.as_ref().ok_or_else(unavailable)?;
            let json = Zeroizing::new(serde_json::to_string(&credentials).map_err(internal)?);
            Some(
                cipher
                    .seal_domain_acme_credentials(
                        &domain.owner,
                        &domain.host,
                        input.provider,
                        &json,
                    )
                    .map_err(internal)?,
            )
        }
        None if existing
            .as_ref()
            .is_some_and(|policy| policy.provider == input.provider) =>
        {
            None
        }
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "请填写该 DNS 服务商要求的凭据",
            ));
        }
    };
    // 大密钥验证期间不阻塞映射读写，取得写锁后复核当前证书代次。
    let _guard = state.mapping_gate.write().await;
    if options.key_source == "reuse" {
        let current = super::domain(&state, &host).await?;
        if current.owner != domain.owner
            || current.certificate.map(|c| c.fingerprint)
                != domain.certificate.as_ref().map(|c| c.fingerprint.clone())
        {
            return Err(conflict());
        }
    }
    // 存储层持有域名锁后读取当前证书，避免并发换证时使用旧到期时间。
    let policy = state
        .db
        .save_domain_acme_policy(
            &domain.host,
            &domain.owner,
            (input.revision > 0).then_some(input.revision),
            &DomainAcmePolicyInput {
                provider: input.provider,
                email: input.email,
                enabled: input.enabled,
                renew_before_days: input.renew_before_days,
                options,
            },
            sealed.as_deref(),
            now(),
            &sealed_secrets,
        )
        .await
        .map_err(internal)?
        .ok_or_else(conflict)?;
    state
        .history
        .operation(&actor, &domain.host, "update", "public_domain_renewal");
    response(&state, &domain, available, Some(policy))
}

pub(crate) fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    email.len() <= 254
        && (1..=64).contains(&local.len())
        && !local.starts_with(['-', '.'])
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._%+-".contains(&byte))
        && domain.contains('.')
        && !domain.starts_with("*.")
        && !domain.ends_with('.')
        && domain.parse::<Ipv4Addr>().is_err()
        && normalize_public_domain(domain).is_ok()
}
