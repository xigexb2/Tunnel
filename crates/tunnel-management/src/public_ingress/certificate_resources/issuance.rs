//! 独立证书签发配置、凭据校验和显式任务调度。

use super::{Api, ApiError, AppState, Arc, HeaderMap, Json, Path, Permission, State, StatusCode};
use super::{auth, failure, json, write_guard};
use crate::acme::{Availability, Credentials, valid_email};
use axum::{Extension, extract::rejection::JsonRejection};
use serde::Deserialize;
use tunnel_storage::{AcmeOptions, DomainAcmeProvider};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IssuanceInput {
    domains: Vec<String>,
    provider: String,
    enabled: bool,
    email: String,
    dns_provider: Option<DomainAcmeProvider>,
    credential_id: Option<String>,
    #[serde(default = "default_renew_before_days")]
    renew_before_days: u16,
    revision: i64,
}

fn default_renew_before_days() -> u16 {
    10
}

pub(super) async fn read_issuance(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let owner = owner(&state, &id, &account.username, account.role == "admin").await?;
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
    payload: Result<Json<IssuanceInput>, JsonRejection>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let Json(input) =
        payload.map_err(|error| ApiError(error.status(), "签发参数格式或长度无效"))?;
    if !(2..=60).contains(&input.renew_before_days) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "提前续签天数需在 2–60 天内",
        ));
    }
    if input.revision < 0 || !valid_email(input.email.trim()) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "签发版本或联系邮箱无效"));
    }
    let owner = owner(&state, &id, &account.username, account.role == "admin").await?;
    let provider = input.provider.trim().to_ascii_lowercase();
    let dns_provider = input.dns_provider.map(DomainAcmeProvider::as_str);
    let method = match (provider.as_str(), input.dns_provider) {
        ("dns01", Some(dns)) if dns != DomainAcmeProvider::Http01 => dns,
        ("http01", None) => DomainAcmeProvider::Http01,
        ("http01", Some(_)) => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "HTTP-01 不需要 DNS 服务商",
            ));
        }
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
    Credentials::validate_reference(&state, &owner, method, input.credential_id.as_deref()).await?;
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
            input.credential_id.as_deref(),
            &domains,
            input.revision,
            input.renew_before_days,
        )
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "签发配置或域名归属已变更，或签发已排队或正在执行，请刷新后重试",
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

pub(super) async fn credentials(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let owner = owner(&state, &id, &account.username, account.role == "admin").await?;
    crate::acme::credential_choices(&state, &owner).await
}

async fn owner(state: &State, id: &str, username: &str, admin: bool) -> Result<String, ApiError> {
    let owner = state
        .db
        .public_certificate_owner_by_id(id)
        .await
        .map_err(failure)?
        .filter(|value| admin || value == username)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "SSL证书不存在"))?;
    if state
        .db
        .public_certificate_source(id, &owner)
        .await
        .map_err(failure)?
        .as_deref()
        != Some("acme")
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "手动上传的SSL证书不能配置或执行自动签发",
        ));
    }
    Ok(owner)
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
    let owner = owner(&state, &id, &account.username, account.role == "admin").await?;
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
    // 同一版本重发只返回现有任务，避免响应丢失时重复下单。
    let primary = config.domains[0].as_str();
    if matches!(config.status.as_str(), "scheduled" | "running") {
        tracing::info!(target: "tunnel_console::management", runtime_event = "acme.step", domain = primary, status = %config.status, "已存在签发任务，复用当前进度");
        return Ok(Json(json!({"config":config})));
    }
    let now = tunnel_pki::now();
    if config.manual_retry_at.is_some_and(|at| at > now) {
        tracing::warn!(target: "tunnel_console::management", runtime_event = "acme.step", domain = primary, "仍在手动签发保护期，未重复下单");
        return Err(ApiError(
            StatusCode::CONFLICT,
            "上次签发仍在 5 分钟保护期内，请按页面提示的时间再次执行",
        ));
    }
    if !state
        .db
        .schedule_public_certificate_issuance(&id, &owner, input.revision, now)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "签发任务未入队，请核对域名归属与最新配置",
        ));
    }
    tracing::info!(target: "tunnel_console::management", runtime_event = "acme.step", domain = primary, certificate = %id, count = config.domains.len(), "手动签发任务已入队");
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
