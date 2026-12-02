//! 串行校验登录密码，并在请求断开后完成已开始的失败记录。

use crate::{
    ApiError, LoginIpBans, SecurityPolicy, SecuritySettings,
    credential_input::Password,
    failure,
    login_captcha::{
        CaptchaAnswer, LoginCaptcha, LoginError, captcha_required, validate_username, verify_ip,
    },
};
use axum::http::StatusCode;
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use tunnel_session::State;
use tunnel_storage::Account;

use super::password::{mask_missing_account, verify_and_upgrade};

const FAILED_RESPONSE_DELAY: Duration = Duration::from_millis(350);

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
    validate_username(&input.username)?;
    let permit = Arc::clone(&state.login_gate)
        .try_acquire_owned()
        .map_err(|_| {
            state.history.login(&input.username, "", ip, "rate_limited");
            ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试")
        })?;
    // 独立任务持有全局校验许可，避免断开连接中止计数或绕开并发限制。
    let result = tokio::spawn(async move {
        verify_ip(&bans, ip)?;
        let settings = policy.get().await?;
        let account = authenticate_attempt(&state, &protection, &bans, settings, ip, input).await?;
        Ok((account, permit))
    })
    .await
    .map_err(failure)?;
    if matches!(result, Err(LoginError::InvalidPassword(_))) {
        tokio::time::sleep(FAILED_RESPONSE_DELAY).await;
    }
    result
}

async fn authenticate_attempt(
    state: &State,
    protection: &LoginCaptcha,
    bans: &LoginIpBans,
    settings: SecuritySettings,
    ip: IpAddr,
    input: Login,
) -> Result<Account, LoginError> {
    protection
        .verify(
            ip,
            &input.username,
            input.captcha,
            settings.captcha_after_failures,
        )
        .inspect_err(|error| {
            let reason = if error.0 == StatusCode::TOO_MANY_REQUESTS {
                "rate_limited"
            } else {
                "captcha_required"
            };
            state.history.login(&input.username, "", ip, reason);
        })?;
    let account = state.db.account(&input.username).await.map_err(failure)?;
    let owner = match account.filter(|account| account.enabled) {
        Some(account) => {
            if verify_and_upgrade(&state.db, &account, input.password).await? {
                protection.clear_attempts(Some(ip))?;
                return Ok(account);
            }
            account.username
        }
        None => {
            mask_missing_account(input.password).await?;
            String::new()
        }
    };
    state
        .history
        .login(&input.username, &owner, ip, "invalid_credentials");
    let failures = protection.failed(ip)?;
    if failures >= settings.lock_after_failures {
        if let Err(error) = bans.lock_with_duration(ip, settings.ip_lock_seconds).await {
            tracing::error!(%error, "持久化管理入口地址锁定失败");
            if bans.locked_until(ip).is_none() {
                return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, "登录防护暂不可用").into());
            }
        }
        protection.clear_attempts(Some(ip))?;
        state
            .history
            .login(&input.username, &owner, ip, "login_ip_locked");
        return Err(LoginError::Blocked);
    }
    let error = if failures >= settings.captcha_after_failures {
        captcha_required()
    } else {
        ApiError(StatusCode::UNAUTHORIZED, "账号或密码不正确")
    };
    Err(LoginError::InvalidPassword(error))
}
