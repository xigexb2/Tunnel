//! 账号登录、会话控制和管理操作。

use super::{Api, ApiError, failure, write_guard};
use anyhow::Result;
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use axum::{
    Extension, Json,
    extract::State as AppState,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tunnel_authorization::{Permission, allows};
use tunnel_pki as pki;
use tunnel_session::{LoginSession, State};
use tunnel_storage::Account;

/// 管理入口经可信 HTTPS 反向代理访问时启用安全 Cookie
#[derive(Clone, Copy, Default)]
pub struct AdminCookiePolicy {
    secure: bool,
}

impl AdminCookiePolicy {
    pub fn new(secure: bool) -> Self {
        Self { secure }
    }

    fn session(self, value: &str, max_age: u32) -> Result<HeaderValue, ApiError> {
        let secure = if self.secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "xigexb_session={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
        ))
        .map_err(failure)
    }
}

#[derive(Deserialize)]
pub(super) struct Login {
    #[serde(default = "default_username")]
    username: String,
    password: String,
}
fn default_username() -> String {
    "admin".into()
}

#[derive(Deserialize)]
pub(super) struct NewAccount {
    username: String,
    role: String,
    password: String,
}
#[derive(Deserialize)]
pub(super) struct PasswordChange {
    current: String,
    password: String,
}
pub fn hash(value: &str) -> Result<String> {
    anyhow::ensure!((12..=256).contains(&value.len()), "密码需要 12–256 字节");
    Argon2::default()
        .hash_password(value.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow::anyhow!("{error}"))
}

pub(super) fn verify(hash: &str, supplied: &str) -> bool {
    supplied.len() <= 256
        && PasswordHash::new(hash).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(supplied.as_bytes(), &hash)
                .is_ok()
        })
}

pub(super) fn session(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|cookie| cookie.trim().strip_prefix("xigexb_session="))
}

pub(super) async fn auth(
    state: &State,
    headers: &HeaderMap,
    permission: Permission,
) -> Result<Account, ApiError> {
    let project = crate::projects::requested(headers)?;
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        return crate::projects::service_auth(state, value, project.as_deref(), permission).await;
    }
    let account = session_account(state, headers).await?;
    if let Some(project) = project.as_deref()
        && matches!(permission, Permission::Read | Permission::Configure)
    {
        return crate::projects::member_auth(state, project, account, permission).await;
    }
    check_permission(account, permission)
}

pub(super) async fn session_account(
    state: &State,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    let rejected = || ApiError(StatusCode::UNAUTHORIZED, "请登录管理后台");
    let key = session(headers).ok_or_else(rejected)?;
    let (username, revision) = {
        let sessions = state.sessions.lock().await;
        sessions
            .get(&pki::fingerprint(key.as_bytes()))
            .filter(|session| session.expires > Instant::now())
            .map(|session| (session.username.clone(), session.revision))
            .ok_or_else(rejected)?
    };
    state
        .db
        .account(&username)
        .await
        .map_err(failure)?
        .filter(|account| account.enabled && account.revision == revision)
        .ok_or_else(rejected)
}

pub(super) fn check_permission(
    account: Account,
    permission: Permission,
) -> Result<Account, ApiError> {
    if !account.enabled || !allows(&account.role, account.must_change, permission) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            if account.must_change {
                "首次登录需要修改密码"
            } else {
                "当前角色没有此操作的权限"
            },
        ));
    }
    Ok(account)
}

pub(super) async fn login(
    AppState(state): AppState<Arc<State>>,
    cookie_policy: Option<Extension<AdminCookiePolicy>>,
    headers: HeaderMap,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Json(input): Json<Login>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let permit = state.login_gate.try_acquire().map_err(|_| {
        state
            .history
            .login(&input.username, "", peer, "rate_limited");
        ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试")
    })?;
    let account = state.db.account(&input.username).await.map_err(failure)?;
    let Some(account) = account.filter(|account| account.enabled) else {
        state
            .history
            .login(&input.username, "", peer, "invalid_credentials");
        tokio::time::sleep(Duration::from_millis(350)).await;
        return Err(ApiError(StatusCode::UNAUTHORIZED, "账号或密码不正确"));
    };
    let snapshot = account.password.clone();
    let allowed = tokio::task::spawn_blocking(move || verify(&snapshot, &input.password))
        .await
        .map_err(failure)?;
    if !allowed {
        state.history.login(
            &account.username,
            &account.username,
            peer,
            "invalid_credentials",
        );
        tokio::time::sleep(Duration::from_millis(350)).await;
        return Err(ApiError(StatusCode::UNAUTHORIZED, "账号或密码不正确"));
    }
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| session.expires > Instant::now());
    if sessions.len() >= 1024
        || sessions
            .values()
            .filter(|item| item.username == account.username)
            .count()
            >= 32
    {
        state
            .history
            .login(&account.username, &account.username, peer, "session_limit");
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "登录会话数达到上限",
        ));
    }
    let key = pki::random_secret();
    sessions.insert(
        pki::fingerprint(key.as_bytes()),
        LoginSession {
            username: account.username.clone(),
            revision: account.revision,
            expires: Instant::now() + Duration::from_secs(3600),
        },
    );
    drop(permit);
    state
        .history
        .login(&account.username, &account.username, peer, "authenticated");
    let mut response = Json(json!(account)).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie_policy.unwrap_or_default().0.session(&key, 3600)?,
    );
    Ok(response)
}

pub(super) async fn logout(
    AppState(state): AppState<Arc<State>>,
    cookie_policy: Option<Extension<AdminCookiePolicy>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    if let Some(key) = session(&headers) {
        state
            .sessions
            .lock()
            .await
            .remove(&pki::fingerprint(key.as_bytes()));
    }
    let mut response = Json(json!({"ok": true})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie_policy.unwrap_or_default().0.session("", 0)?,
    );
    Ok(response)
}

pub(super) async fn change_password(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<PasswordChange>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Profile).await?;
    let _permit = state
        .login_gate
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试"))?;
    let check = account.password.clone();
    let new = tokio::task::spawn_blocking(move || {
        anyhow::ensure!(verify(&check, &input.current), "当前密码不正确");
        hash(&input.password)
    })
    .await
    .map_err(failure)?
    .map_err(failure)?;
    let affected = state
        .db
        .change_password(&account, &new)
        .await
        .map_err(failure)?;
    if !affected {
        return Err(ApiError(StatusCode::CONFLICT, "密码已变化，请重试"));
    }
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| session.username != account.username);
    Ok(Json(json!({"ok":true})))
}

pub(super) async fn profile(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Profile).await?;
    Ok(Json(json!(account)))
}

pub(super) async fn accounts(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    Ok(Json(json!(state.db.accounts().await.map_err(failure)?)))
}

pub(super) async fn create_account(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<NewAccount>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _permit = state
        .login_gate
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试"))?;
    if !matches!(input.role.as_str(), "maintainer" | "operator" | "viewer")
        || !(3..=40).contains(&input.username.len())
        || !input.username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "账号名称或角色无效"));
    }
    let password = tokio::task::spawn_blocking(move || hash(&input.password))
        .await
        .map_err(failure)?
        .map_err(failure)?;
    state
        .db
        .create_account(&input.username, &input.role, &password, true)
        .await
        .map_err(failure)?;
    Ok(Json(
        json!({"username": input.username,"role": input.role,"must_change": true,"enabled":true,"revision":"0"}),
    ))
}
