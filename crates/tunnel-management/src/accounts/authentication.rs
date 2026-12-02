//! 串行校验登录密码，并在请求断开后完成已开始的失败记录。

use crate::{
    ApiError, LoginIpBans, SecurityPolicy, SecuritySettings,
    credential_input::Password,
    failure,
    login_captcha::{CaptchaAnswer, LoginCaptcha, LoginError, verify_ip},
};
use axum::http::StatusCode;
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use tunnel_session::State;
use tunnel_storage::Account;

use super::password::verify_and_upgrade;

#[derive(Deserialize)]
pub(crate) struct Login {
    #[serde(default = "default_username")]
    username: String,
    password: Password,
    captcha: Option<CaptchaAnswer>,
}

fn default_username() -> String {
    "admin".into()
}

pub(super) async fn authenticate(
    state: Arc<State>,
    protection: LoginCaptcha,
    bans: LoginIpBans,
    policy: SecurityPolicy,
    ip: IpAddr,
    input: Login,
) -> Result<(Account, OwnedSemaphorePermit), LoginError> {
    let permit = Arc::clone(&state.login_gate)
        .try_acquire_owned()
        .map_err(|_| {
            state.history.login(&input.username, "", ip, "rate_limited");
            ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试")
        })?;
    // 独立任务持有全局校验许可，避免断开连接中止计数或绕开并发限制。
    tokio::spawn(async move {
        verify_ip(&bans, ip)?;
        let settings = policy.get().await?;
        let account = authenticate_attempt(&state, &protection, &bans, settings, ip, input).await?;
        Ok((account, permit))
    })
    .await
    .map_err(failure)?
}

async fn authenticate_attempt(
    state: &State,
    protection: &LoginCaptcha,
    bans: &LoginIpBans,
    settings: SecuritySettings,
    ip: IpAddr,
    input: Login,
) -> Result<Account, LoginError> {
    let mut attempt = protection.begin(ip, &input.username)?;
    attempt
        .verify(input.captcha, settings.captcha_after_failures)
        .inspect_err(|_| {
            state
                .history
                .login(&input.username, "", ip, "captcha_required");
        })?;
    let account = state.db.account(&input.username).await.map_err(failure)?;
    let owner = match account.filter(|account| account.enabled) {
        Some(account) => {
            if verify_and_upgrade(&state.db, &account, input.password).await? {
                attempt.clear();
                protection.clear_ip(ip)?;
                return Ok(account);
            }
            account.username
        }
        None => String::new(),
    };
    state
        .history
        .login(&input.username, &owner, ip, "invalid_credentials");
    let error = attempt.failed(settings.captcha_after_failures);
    if protection.ip_failed(ip, settings.lock_after_failures)? {
        if let Err(error) = bans.lock_with_duration(ip, settings.ip_lock_seconds).await {
            tracing::error!(%error, "持久化管理入口地址锁定失败");
            if bans.locked_until(ip).is_none() {
                return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "登录防护暂不可用").into());
            }
        }
        protection.clear_ip(ip)?;
        state
            .history
            .login(&input.username, &owner, ip, "login_ip_locked");
        return Err(LoginError::Blocked);
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    Err(error.into())
}
