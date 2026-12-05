//! 依次校验登录密码与二次验证，并在请求断开后完成已开始的失败记录。

use crate::{
    ApiError, LoginIpBans, RolePermissions, SecurityPolicy, SecuritySettings,
    credential_input::Password,
    failure,
    login_captcha::{
        CaptchaAnswer, LoginCaptcha, LoginError, captcha_required, two_factor_required,
        validate_username, verify_ip,
    },
};
use axum::http::StatusCode;
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use tunnel_session::State;
use tunnel_storage::Account;

use super::{
    password::{mask_missing_account, verify_login},
    totp::{LoginCode, verify_login_code},
};

const FAILED_RESPONSE_DELAY: Duration = Duration::from_millis(350);

#[derive(Deserialize)]
pub(crate) struct Login {
    #[serde(default = "default_username")]
    username: String,
    password: Password,
    code: Option<Password>,
    recovery_code: Option<Password>,
    #[serde(default)]
    reset_two_factor: bool,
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
    permissions: RolePermissions,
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
        let account = authenticate_attempt(
            &state,
            &protection,
            &bans,
            settings,
            &permissions,
            ip,
            input,
        )
        .await?;
        Ok((account, permit))
    })
    .await
    .map_err(failure)?;
    if matches!(result, Err(LoginError::InvalidCredential(_))) {
        tokio::time::sleep(FAILED_RESPONSE_DELAY).await;
    }
    result
}

pub(super) async fn check_login_role(
    state: &State,
    permissions: &RolePermissions,
    account: &Account,
    ip: IpAddr,
) -> Result<(), LoginError> {
    if permissions.sign_in_allowed(account).await {
        return Ok(());
    }
    state
        .history
        .login(&account.username, &account.username, ip, "role_disabled");
    Err(ApiError(StatusCode::FORBIDDEN, "用户角色已禁用").into())
}

async fn authenticate_attempt(
    state: &State,
    protection: &LoginCaptcha,
    bans: &LoginIpBans,
    settings: SecuritySettings,
    permissions: &RolePermissions,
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
            if verify_login(&account, input.password).await? {
                check_login_role(state, permissions, &account, ip).await?;
                match verify_login_code(
                    state,
                    &account,
                    permissions,
                    input.code,
                    input.recovery_code,
                    input.reset_two_factor,
                )
                .await?
                {
                    LoginCode::Accepted => {
                        protection.clear_attempts(Some(ip))?;
                        return Ok(account);
                    }
                    LoginCode::Required => return Err(two_factor_required().into()),
                    LoginCode::Invalid => {}
                    LoginCode::Reset => {
                        // 重置撤销旧修订会话，本次登录只允许绑定到重置后刚提交的账号修订。
                        let revision = account.revision.checked_add(1);
                        let current = state
                            .db
                            .account(&account.username)
                            .await
                            .map_err(failure)?
                            .filter(|row| row.enabled && Some(row.revision) == revision)
                            .ok_or(ApiError(
                                StatusCode::UNAUTHORIZED,
                                "账号状态已变化，请重新登录",
                            ))?;
                        protection.clear_attempts(Some(ip))?;
                        return Ok(current);
                    }
                }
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
        ApiError(StatusCode::UNAUTHORIZED, "登录凭据不正确")
    };
    Err(LoginError::InvalidCredential(error))
}
