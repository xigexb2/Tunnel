//! 仅在授权的域名范围内读写 DNS-01 策略并调度签发。

use super::{Availability, Credentials, worker::RENEW_BEFORE_SECS};
use crate::{Api, ApiError, auth, failure, projects, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::{net::Ipv4Addr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_pki::now;
use tunnel_session::State;
use tunnel_storage::{
    DomainAcmeFailure, DomainAcmePolicy, DomainAcmePolicyInput, DomainAcmeProvider, PublicDomain,
    normalize_public_domain,
};
use zeroize::Zeroizing;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/public-domains/{host}/renewal",
            get(read).put(save).delete(remove),
        )
        .route("/api/v1/public-domains/{host}/renewal/run", post(schedule))
        .layer(DefaultBodyLimit::max(4096))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    provider: DomainAcmeProvider,
    email: String,
    enabled: bool,
    revision: i64,
    credentials: Option<Credentials>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    revision: i64,
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    availability: Option<Extension<Availability>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let domain = domain(&state, &host).await?;
    if account.role != "admin" && account.username != domain.owner {
        return Err(not_found());
    }
    let policy = read_policy(&state, &domain).await?;
    response(is_available(&state, availability), policy)
}

async fn save(
    AppState(state): AppState<Arc<State>>,
    availability: Option<Extension<Availability>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(input): Json<PolicyInput>,
) -> Api {
    let actor = write_actor(&state, &headers).await?;
    let available = is_available(&state, availability);
    if input.enabled && !available {
        return Err(unavailable());
    }
    if input.revision < 0 || !valid_email(&input.email) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "续签版本或联系邮箱无效"));
    }
    let _guard = state.mapping_gate.write().await;
    let domain = domain(&state, &host).await?;
    let dns_name = domain.host.strip_prefix("*.").unwrap_or(&domain.host);
    if !dns_name.contains('.') || dns_name.parse::<Ipv4Addr>().is_ok() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "DNS 续签需要使用已注册的 DNS 域名",
        ));
    }
    let existing = read_policy(&state, &domain).await?;
    if existing.as_ref().map_or(0, |policy| policy.revision) != input.revision {
        return Err(conflict());
    }
    let sealed = match input.credentials {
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
    let stamp = now();
    let next_attempt = domain.certificate.as_ref().map_or(stamp, |certificate| {
        certificate
            .expires_at
            .saturating_sub(RENEW_BEFORE_SECS)
            .max(stamp)
    });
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
            },
            sealed.as_deref(),
            next_attempt,
        )
        .await
        .map_err(internal)?
        .ok_or_else(conflict)?;
    state
        .history
        .operation(&actor, &domain.host, "update", "public_domain_renewal");
    response(available, Some(policy))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Query(input): Query<Revision>,
) -> Api {
    let actor = write_actor(&state, &headers).await?;
    let _guard = state.mapping_gate.write().await;
    let domain = domain(&state, &host).await?;
    if !state
        .db
        .delete_domain_acme_policy(&domain.host, &domain.owner, input.revision)
        .await
        .map_err(internal)?
    {
        return Err(conflict());
    }
    state
        .history
        .operation(&actor, &domain.host, "delete", "public_domain_renewal");
    Ok(Json(json!({"deleted": true})))
}

async fn schedule(
    AppState(state): AppState<Arc<State>>,
    availability: Option<Extension<Availability>>,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(input): Json<Revision>,
) -> Api {
    let actor = write_actor(&state, &headers).await?;
    if !is_available(&state, availability) {
        return Err(unavailable());
    }
    let domain = domain(&state, &host).await?;
    let stamp = now();
    let changed = state
        .db
        .schedule_domain_acme_policy(&domain.host, &domain.owner, input.revision, stamp)
        .await
        .map_err(internal)?;
    let policy = read_policy(&state, &domain).await?.ok_or_else(conflict)?;
    if !changed {
        if policy.revision != input.revision || !policy.enabled {
            return Err(conflict());
        }
        if policy.running_until.is_some_and(|limit| limit > stamp) || policy.next_attempt_at > stamp
        {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "签发正在执行或最近已试过，请稍后重试",
            ));
        }
    } else {
        state
            .history
            .operation(&actor, &domain.host, "schedule", "public_domain_renewal");
    }
    response(true, Some(policy))
}

async fn write_actor(state: &State, headers: &HeaderMap) -> Result<String, ApiError> {
    write_guard(headers)?;
    if projects::requested(headers)?.is_some() {
        return Err(ApiError(StatusCode::FORBIDDEN, "请在个人空间管理域名续签"));
    }
    Ok(auth(state, headers, Permission::Accounts).await?.username)
}

async fn domain(state: &State, host: &str) -> Result<PublicDomain, ApiError> {
    let host = normalize_public_domain(host).map_err(failure)?;
    state
        .db
        .public_domain(&host)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)
}

async fn read_policy(
    state: &State,
    domain: &PublicDomain,
) -> Result<Option<DomainAcmePolicy>, ApiError> {
    state
        .db
        .domain_acme_policy(&domain.host, &domain.owner)
        .await
        .map_err(internal)
}

fn is_available(state: &State, availability: Option<Extension<Availability>>) -> bool {
    state.domain_key_cipher.is_some() && availability.is_some_and(|Extension(value)| value.0)
}

fn response(available: bool, policy: Option<DomainAcmePolicy>) -> Api {
    let policy = policy.map(|policy| {
        let stamp = now();
        let status = if !policy.enabled {
            "idle"
        } else if policy.running_until.is_some_and(|limit| limit > stamp) {
            "running"
        } else if policy.next_attempt_at <= stamp {
            "scheduled"
        } else if policy.last_error.is_some() {
            "failed"
        } else if policy.last_success_at.is_some() {
            "succeeded"
        } else {
            "idle"
        };
        json!({
            "provider": policy.provider, "email": policy.email, "enabled": policy.enabled,
            "revision": policy.revision, "status": status,
            "next_attempt_at": policy.enabled.then_some(policy.next_attempt_at),
            "last_attempt_at": policy.last_attempt_at, "last_success_at": policy.last_success_at,
            "last_error": policy.last_error.map(DomainAcmeFailure::as_str)
        })
    });
    Ok(Json(json!({"available": available, "policy": policy})))
}

fn valid_email(email: &str) -> bool {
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

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "域名不存在")
}

fn conflict() -> ApiError {
    ApiError(
        StatusCode::CONFLICT,
        "续签策略已变更、未启用或正在执行，请刷新后重试",
    )
}

fn unavailable() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "服务端未启用 DNS-01 签发组件",
    )
}

fn internal(_: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "读取或保存续签策略失败")
}
