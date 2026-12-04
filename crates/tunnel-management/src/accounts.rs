//! 账号登录、会话控制和管理操作。

use super::{
    Api, ApiError, ClientIp, LoginIpBans, SecurityPolicy,
    credential_input::{CredentialJson, Password},
    failure,
    login_captcha::{LoginCaptcha, LoginError, verify_ip},
    write_guard,
};
use anyhow::Result;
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

mod authentication;
mod password;
pub(super) mod target_presets;
use authentication::{Login, authenticate};
pub use password::hash;
pub(super) use password::verify;

// 浏览器 Cookie 和服务端会话共享登录时起算的绝对有效期
const ADMIN_SESSION_TTL_SECONDS: u32 = 24 * 60 * 60;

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
pub(super) struct NewAccount {
    username: String,
    role: String,
    password: Password,
}
#[derive(Deserialize)]
pub(super) struct PasswordChange {
    current: Password,
    password: Password,
}
pub(super) fn session(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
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
    Extension(protection): Extension<LoginCaptcha>,
    Extension(bans): Extension<LoginIpBans>,
    Extension(policy): Extension<SecurityPolicy>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    CredentialJson(input): CredentialJson<Login>,
) -> Result<Response, LoginError> {
    verify_ip(&bans, client_ip)?;
    let (account, permit) = authenticate(
        Arc::clone(&state),
        protection,
        bans,
        policy,
        client_ip,
        input,
    )
    .await?;
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| session.expires > Instant::now());
    if sessions.len() >= 1024
        || sessions
            .values()
            .filter(|item| item.username == account.username)
            .count()
            >= 32
    {
        state.history.login(
            &account.username,
            &account.username,
            client_ip,
            "session_limit",
        );
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "登录会话数达到上限").into());
    }
    let key = pki::random_secret();
    sessions.insert(
        pki::fingerprint(key.as_bytes()),
        LoginSession {
            username: account.username.clone(),
            revision: account.revision,
            expires: Instant::now() + Duration::from_secs(u64::from(ADMIN_SESSION_TTL_SECONDS)),
            certificate_download_until: None,
        },
    );
    drop(permit);
    state.history.login(
        &account.username,
        &account.username,
        client_ip,
        "authenticated",
    );
    let mut response = Json(json!(account)).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie_policy
            .unwrap_or_default()
            .0
            .session(&key, ADMIN_SESSION_TTL_SECONDS)?,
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
    Extension(policy): Extension<SecurityPolicy>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<PasswordChange>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Profile).await?;
    policy.validate_password(&input.password).await?;
    let permit = Arc::clone(&state.login_gate)
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试"))?;
    let check = account.password.clone();
    let (permit, new) = tokio::task::spawn_blocking(move || {
        let result = if verify(&check, &input.current) {
            hash(&input.password).map_err(failure)
        } else {
            Err(ApiError(StatusCode::FORBIDDEN, "当前密码不正确"))
        };
        (permit, result)
    })
    .await
    .map_err(failure)?;
    let new = new?;
    // 密码写入与会话清理一旦开始，就在连接断开后继续完成。
    tokio::spawn(async move {
        let _permit = permit;
        let _guard = state.mapping_gate.write().await;
        auth(&state, &headers, Permission::Profile).await?;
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
    })
    .await
    .map_err(failure)?
}

pub(super) async fn profile(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Profile).await?;
    let mut profile = json!(account);
    if !account.must_change {
        profile["server_version"] = json!(env!("CARGO_PKG_VERSION"));
    }
    Ok(Json(profile))
}

pub(super) async fn accounts(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    Ok(Json(json!(state.db.accounts().await.map_err(failure)?)))
}

pub(super) async fn create_account(
    AppState(state): AppState<Arc<State>>,
    Extension(policy): Extension<SecurityPolicy>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<NewAccount>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    policy.validate_password(&input.password).await?;
    let permit = Arc::clone(&state.login_gate)
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试"))?;
    if !matches!(input.role.as_str(), "maintainer" | "operator" | "viewer")
        || !(3..=40).contains(&input.username.len())
        || !input.username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "账号名称或角色无效"));
    }
    let (_permit, password) = tokio::task::spawn_blocking(move || (permit, hash(&input.password)))
        .await
        .map_err(failure)?;
    let password = password.map_err(failure)?;
    // 耗时散列结束后重验会话，避免用失效授权创建账号。
    let _guard = state.mapping_gate.write().await;
    auth(&state, &headers, Permission::Accounts).await?;
    state
        .db
        .create_account(&input.username, &input.role, &password, true)
        .await
        .map_err(failure)?;
    Ok(Json(
        json!({"username": input.username,"role": input.role,"must_change": true,"enabled":true,"revision":"0"}),
    ))
}
