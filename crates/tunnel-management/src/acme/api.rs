//! 仅在授权的域名范围内读写 ACME 策略并调度签发。

use super::{Availability, secrets::Secrets};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_pki::now;
use tunnel_session::State;
use tunnel_storage::{DomainAcmeFailure, DomainAcmePolicy, PublicDomain, normalize_public_domain};
mod credential;
mod save;
use save::save;
pub(crate) use save::valid_email;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/public-domains/{host}/renewal",
            get(read).put(save).delete(remove),
        )
        .route(
            "/api/v1/public-domains/{host}/renewal/credentials",
            get(credentials),
        )
        .route("/api/v1/public-domains/{host}/renewal/run", post(schedule))
        .route("/api/v1/public-domains/{host}/renewal/logs", get(logs))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .merge(super::global::routes())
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
    let domain = readable_domain(&state, &headers, &host).await?;
    let policy = read_policy(&state, &domain).await?;
    response(&state, &domain, is_available(&state, availability), policy)
}

/// 按域名所属账号列出可用于签发的 DNS 凭据，权限与修改策略一致。
async fn credentials(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let domain = domain(&state, &host).await?;
    super::credential_choices(&state, &domain.owner).await
}

async fn logs(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    let domain = readable_domain(&state, &headers, &host).await?;
    let items = state
        .db
        .domain_acme_logs(&domain.host, &domain.owner)
        .await
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "读取签发日志失败"))?;
    Ok(Json(json!({"items": items})))
}

/// 续签策略和签发日志共用域名授权，普通账号不能读取其他账号的订单。
async fn readable_domain(
    state: &State,
    headers: &HeaderMap,
    host: &str,
) -> Result<PublicDomain, ApiError> {
    let account = auth(state, headers, Permission::Read).await?;
    let domain = domain(state, host).await?;
    if account.role != "admin" && account.username != domain.owner {
        return Err(not_found());
    }
    Ok(domain)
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
        if policy.running_until.is_some_and(|limit| limit > stamp)
            || policy.next_attempt_at > stamp
            || policy.retries_exhausted()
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
    response(&state, &domain, true, Some(policy))
}

async fn write_actor(state: &State, headers: &HeaderMap) -> Result<String, ApiError> {
    write_guard(headers)?;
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

fn response(
    state: &State,
    domain: &PublicDomain,
    available: bool,
    policy: Option<DomainAcmePolicy>,
) -> Api {
    let (eab_configured, custom_key_configured) = if let Some(policy) = &policy {
        let secrets =
            Secrets::open(state, &domain.owner, &domain.host, policy).map_err(internal)?;
        (secrets.eab.is_some(), secrets.key.is_some())
    } else {
        (false, false)
    };
    let policy = policy.map(|policy| {
        let stamp = now();
        let status = if !policy.enabled {
            "idle"
        } else if policy.running_until.is_some_and(|limit| limit > stamp) {
            "running"
        } else if policy.retries_exhausted() {
            "exhausted"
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
            "credential_id": policy.credential_id,
            "renew_before_days": policy.renew_before_days, "options":policy.options,
            "eab_configured":eab_configured, "custom_key_configured":custom_key_configured,
            "revision": policy.revision, "status": status,
            "failure_count": policy.failure_count,
            "next_attempt_at": (policy.enabled && !policy.retries_exhausted()).then_some(policy.next_attempt_at),
            "last_attempt_at": policy.last_attempt_at, "last_success_at": policy.last_success_at,
            "last_error": policy.last_error.map(DomainAcmeFailure::as_str)
        })
    });
    Ok(Json(json!({"available": available, "policy": policy})))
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
        "服务端未启用 ACME 签发组件",
    )
}

pub(super) fn internal(_: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, "读取或保存续签策略失败")
}
