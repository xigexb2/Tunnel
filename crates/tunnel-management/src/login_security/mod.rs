//! 管理员查看登录防护状态与调整节点本地策略。

use crate::{
    Api, ApiError, ClientIp, LoginIpBans, SecurityPolicy, SecuritySettings, accounts, failure,
    login_captcha::LoginCaptcha, projects, write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, put},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{cmp::Reverse, future::Future, net::IpAddr, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;

mod ban_rules;

const PREFIX: &str = "/api/v1/login-security";

pub(super) fn router() -> Router<Arc<State>> {
    let local = Router::new()
        .route("/policy", get(policy).patch(update_policy))
        .route("/attempts", get(attempts).delete(clear_attempts))
        .route("/attempts/{ip}", delete(clear_attempt))
        .route("/bans", get(bans).delete(clear_bans))
        .route("/bans/{ip}", put(set_ban).delete(remove_ban))
        .merge(ban_rules::router());
    Router::new().nest(PREFIX, local)
}

async fn admin(state: &State, headers: &HeaderMap, write: bool) -> Result<Account, ApiError> {
    if write {
        write_guard(headers)?;
    }
    if projects::requested(headers)?.is_some() {
        return Err(ApiError(StatusCode::FORBIDDEN, "请在个人空间管理登录安全"));
    }
    let account = accounts::session_account(state, headers).await?;
    accounts::check_permission(account, Permission::Accounts)
}

fn mutation_permit(state: &State) -> Result<OwnedSemaphorePermit, ApiError> {
    Arc::clone(&state.login_gate)
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试"))
}

async fn finish_mutation(
    permit: OwnedSemaphorePermit,
    operation: impl Future<Output = Api> + Send + 'static,
) -> Api {
    // 请求断开后继续完成已经受理的持久化和审计，再释放登录校验许可。
    tokio::spawn(async move {
        let _permit = permit;
        operation.await
    })
    .await
    .map_err(failure)?
}

fn unavailable(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "管理入口封禁记录修改失败");
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "无法保存管理入口封禁记录")
}

#[derive(Deserialize)]
struct PolicyUpdate {
    expected_revision: String,
    #[serde(flatten)]
    settings: SecuritySettings,
}

async fn policy(
    AppState(state): AppState<Arc<State>>,
    Extension(policy): Extension<SecurityPolicy>,
    headers: HeaderMap,
) -> Api {
    admin(&state, &headers, false).await?;
    Ok(Json(json!(policy.document().await?)))
}

async fn update_policy(
    AppState(state): AppState<Arc<State>>,
    Extension(policy): Extension<SecurityPolicy>,
    Extension(bans): Extension<LoginIpBans>,
    headers: HeaderMap,
    Json(input): Json<PolicyUpdate>,
) -> Api {
    let actor = admin(&state, &headers, true).await?;
    let revision = input
        .expected_revision
        .parse()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "安全策略版本无效"))?;
    finish_mutation(mutation_permit(&state)?, async move {
        let applied = policy.update(&bans, revision, input.settings).await?;
        state.history.operation(
            &actor.username,
            "login-security",
            "update",
            "login_security_policy",
        );
        Ok(Json(json!(applied)))
    })
    .await
}

#[derive(Deserialize)]
struct Search {
    ip: Option<IpAddr>,
    keyword: Option<String>,
    page: Option<usize>,
    page_size: Option<usize>,
}

impl Search {
    fn bounds(&self) -> Result<(usize, usize, usize), ApiError> {
        let page = self.page.unwrap_or(1);
        let size = self.page_size.unwrap_or(10);
        if page == 0
            || !(1..=100).contains(&size)
            || self.keyword.as_ref().is_some_and(|value| value.len() > 256)
        {
            return Err(ApiError(StatusCode::BAD_REQUEST, "分页参数无效"));
        }
        Ok((page, size, (page - 1).saturating_mul(size)))
    }

    fn matches(&self, ip: IpAddr) -> bool {
        self.ip.is_none_or(|target| target.to_canonical() == ip)
    }

    fn keyword(&self) -> Option<String> {
        self.keyword
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase)
    }
}

fn page_response<T: Serialize>(items: Vec<T>, total: usize, page: usize, size: usize) -> Api {
    Ok(Json(
        json!({"items":items,"total":total,"page":page,"page_size":size}),
    ))
}

async fn attempts(
    AppState(state): AppState<Arc<State>>,
    Extension(protection): Extension<LoginCaptcha>,
    headers: HeaderMap,
    Query(search): Query<Search>,
) -> Api {
    admin(&state, &headers, false).await?;
    let (page, size, offset) = search.bounds()?;
    let mut rows = protection.failures()?;
    let keyword = search.keyword();
    rows.retain(|row| {
        search.matches(row.ip)
            && keyword.as_ref().is_none_or(|value| {
                row.ip.to_string().contains(value) || row.failures.to_string().contains(value)
            })
    });
    rows.sort_unstable_by_key(|row| (Reverse(row.last_failed_at), row.ip));
    let total = rows.len();
    page_response(
        rows.into_iter().skip(offset).take(size).collect(),
        total,
        page,
        size,
    )
}

async fn clear_attempts(
    AppState(state): AppState<Arc<State>>,
    Extension(protection): Extension<LoginCaptcha>,
    headers: HeaderMap,
) -> Api {
    reset_attempts(&state, &protection, &headers, None).await
}

async fn clear_attempt(
    AppState(state): AppState<Arc<State>>,
    Extension(protection): Extension<LoginCaptcha>,
    headers: HeaderMap,
    Path(ip): Path<IpAddr>,
) -> Api {
    reset_attempts(&state, &protection, &headers, Some(ip.to_canonical())).await
}

async fn reset_attempts(
    state: &State,
    protection: &LoginCaptcha,
    headers: &HeaderMap,
    ip: Option<IpAddr>,
) -> Api {
    let actor = admin(state, headers, true).await?;
    let _permit = mutation_permit(state)?;
    protection.clear_attempts(ip)?;
    let subject = ip.map_or_else(|| "all".into(), |ip| ip.to_string());
    state.history.operation(
        &actor.username,
        &subject,
        "clear",
        "login_security_attempts",
    );
    Ok(Json(json!({"ok":true})))
}

async fn bans(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    headers: HeaderMap,
    Query(search): Query<Search>,
) -> Api {
    admin(&state, &headers, false).await?;
    let (page, size, offset) = search.bounds()?;
    let keyword = search.keyword();
    let (items, total) = bans.page(search.ip, keyword.as_deref(), offset, size);
    page_response(items, total, page, size)
}

#[derive(Deserialize)]
struct BanUpdate {
    duration_seconds: u64,
}

async fn set_ban(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    Extension(ClientIp(source)): Extension<ClientIp>,
    headers: HeaderMap,
    Path(ip): Path<IpAddr>,
    Json(input): Json<BanUpdate>,
) -> Api {
    let actor = admin(&state, &headers, true).await?;
    let ip = ip.to_canonical();
    if ip == source.to_canonical() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "不能锁定当前访问地址"));
    }
    if !(60..=31_536_000).contains(&input.duration_seconds) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "锁定时长须为一分钟到一年",
        ));
    }
    finish_mutation(mutation_permit(&state)?, async move {
        bans.put(ip, input.duration_seconds)
            .await
            .map_err(unavailable)?;
        state.history.operation(
            &actor.username,
            &ip.to_string(),
            "lock",
            "login_security_ban",
        );
        Ok(Json(json!({"ok":true})))
    })
    .await
}

async fn remove_ban(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    Extension(protection): Extension<LoginCaptcha>,
    headers: HeaderMap,
    Path(ip): Path<IpAddr>,
) -> Api {
    let actor = admin(&state, &headers, true).await?;
    let ip = ip.to_canonical();
    finish_mutation(mutation_permit(&state)?, async move {
        protection.clear_attempts(Some(ip))?;
        bans.remove(ip).await.map_err(unavailable)?;
        state.history.operation(
            &actor.username,
            &ip.to_string(),
            "release",
            "login_security_ban",
        );
        Ok(Json(json!({"ok":true})))
    })
    .await
}

async fn clear_bans(
    AppState(state): AppState<Arc<State>>,
    Extension(bans): Extension<LoginIpBans>,
    Extension(protection): Extension<LoginCaptcha>,
    headers: HeaderMap,
) -> Api {
    let actor = admin(&state, &headers, true).await?;
    finish_mutation(mutation_permit(&state)?, async move {
        protection.clear_matching(|ip| bans.locked_until(ip).is_some())?;
        bans.clear().await.map_err(unavailable)?;
        state
            .history
            .operation(&actor.username, "all", "release", "login_security_ban");
        Ok(Json(json!({"ok":true})))
    })
    .await
}
