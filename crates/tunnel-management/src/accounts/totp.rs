//! 按 RFC 6238 验证管理账号动态码，并通过持久计数阻止同一时间步重放。
//!
//! 创建时间：2026-12-05T15:52:29+08:00
//! 版本：0.0.1
//! 作者：xigexb

mod enrollment;
mod recovery;
pub(crate) use enrollment::router;

use super::password::verify_login;
use crate::{ApiError, credential_input::Password, failure, role_permissions::RolePermissions};
use axum::http::StatusCode;
use ring::hmac;
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use tunnel_session::State;
use tunnel_storage::{Account, AccountTotp, DeviceKeyCipher};

/// RFC 6238 时间步长度，单位为秒。
const STEP: u64 = 30;
/// 将动态截断值限制为六位十进制数字。
const MODULUS: u32 = 1_000_000;
/// 随机 HMAC-SHA1 种子的长度，单位为字节。
const SEED_BYTES: usize = 20;

/// 敏感操作凭据按账号当前绑定状态选择，启用动态码的账号只接受动态码。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SensitiveProof {
    /// 未绑定动态码时使用的当前账号密码。
    pub(crate) password: Option<Password>,
    /// 已绑定动态码时使用的六位验证码。
    pub(crate) code: Option<Password>,
}

/// 在密码校验成功后告诉登录处理器是否需要动态码以及校验结果。
pub(crate) enum LoginCode {
    /// 本次密码认证可以继续签发会话。
    Accepted,
    /// 恢复码已解绑动态码，签发会话前须读取新账号修订号。
    Reset,
    /// 已绑定动态码，但本次登录尚未提交第二因素。
    Required,
    /// 第二因素无效、已使用或与当前账号状态不一致。
    Invalid,
}

/// 读取当前账号是否已绑定动态码。
///
/// # Errors
///
/// 存储查询失败时返回管理请求错误。
pub(crate) async fn enabled(state: &State, account: &Account) -> Result<bool, ApiError> {
    state
        .db
        .has_account_totp(&account.username)
        .await
        .map_err(failure)
}

/// 校验正确密码之后的动态码或一次性恢复码。
///
/// 调用方将无效凭据计入登录保护，处理 `Reset` 时按新账号修订号签发会话。
///
/// # Cancel safety
///
/// 登录后台任务持有校验许可并持续到存储操作结束。请求中断仍可能消费动态码或恢复码。
pub(crate) async fn verify_login_code(
    state: &State,
    account: &Account,
    permissions: &RolePermissions,
    code: Option<Password>,
    recovery_code: Option<Password>,
    reset_two_factor: bool,
) -> Result<LoginCode, ApiError> {
    if let Some(recovery_code) = recovery_code {
        if code.is_some() {
            return Ok(LoginCode::Invalid);
        }
        return recovery::verify(
            state,
            account,
            permissions,
            &recovery_code,
            reset_two_factor,
        )
        .await;
    }
    if reset_two_factor {
        return Ok(LoginCode::Invalid);
    }
    // 只有当前没有绑定时才允许密码单因素完成验证。
    let Some(factor) = state
        .db
        .account_totp(&account.username)
        .await
        .map_err(failure)?
    else {
        return Ok(LoginCode::Accepted);
    };
    let Some(code) = code else {
        return Ok(LoginCode::Required);
    };
    if consume(state, account, &factor, &code).await? {
        Ok(LoginCode::Accepted)
    } else {
        Ok(LoginCode::Invalid)
    }
}

/// 复核已登录账号的敏感凭据，调用方持有密码计算许可并在写入前重验会话。
///
/// # Errors
///
/// 凭据错误或与当前绑定状态不匹配时返回 403，动态码超出校验额度时返回 429。
///
/// # Cancel safety
///
/// 动态码可能在敏感操作提交前已消费。操作失败或响应中断后须使用新动态码重试。
pub(crate) async fn confirm_sensitive(
    state: &State,
    account: &Account,
    proof: SensitiveProof,
) -> Result<(), ApiError> {
    match state
        .db
        .account_totp(&account.username)
        .await
        .map_err(failure)?
    {
        Some(factor) => {
            let valid = match (proof.password, proof.code) {
                (None, Some(code)) => consume(state, account, &factor, &code).await?,
                _ => false,
            };
            if !valid {
                state.history.operation(
                    &account.username,
                    &account.username,
                    "verify_sensitive_action",
                    "invalid_totp",
                );
                return Err(invalid_code());
            }
        }
        None => {
            let valid = match (proof.password, proof.code) {
                (Some(password), None) => verify_login(account, password).await?,
                _ => false,
            };
            if !valid {
                return Err(ApiError(StatusCode::FORBIDDEN, "当前密码不正确"));
            }
        }
    }
    Ok(())
}

/// 验证时间步并对当前绑定执行原子条件更新，返回是否成功消费。
async fn consume(
    state: &State,
    account: &Account,
    factor: &AccountTotp,
    code: &str,
) -> Result<bool, ApiError> {
    let Some(counter) = verified_counter(state, account, factor, code).await? else {
        return Ok(false);
    };
    state
        .db
        .consume_account_totp(&account.username, factor.generation, counter)
        .await
        .map_err(failure)
}

/// 取得一次校验额度，解密当前绑定并返回匹配的未使用时间步。
async fn verified_counter(
    state: &State,
    account: &Account,
    factor: &AccountTotp,
    code: &str,
) -> Result<Option<i64>, ApiError> {
    limit_attempts(state, &account.username).await?;
    let seed = cipher(state)?
        .open_account_totp(&account.username, factor.generation, &factor.sealed_seed)
        .map_err(failure)?;
    match_counter(&seed, code, factor.last_counter)
}

/// 通过进程内账号额度约束动态码和恢复码校验频率。
async fn limit_attempts(state: &State, username: &str) -> Result<(), ApiError> {
    if state.allow_totp_attempt(username).await {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "动态码校验过于频繁，请稍后重试",
        ))
    }
}

/// 借用当前部署的密钥加密器，未初始化时返回 503。
fn cipher(state: &State) -> Result<&DeviceKeyCipher, ApiError> {
    state.domain_key_cipher.as_deref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "账号安全密钥暂不可用",
    ))
}

/// 统一生成动态码错误、过期或重放时的响应。
fn invalid_code() -> ApiError {
    ApiError(
        StatusCode::FORBIDDEN,
        "动态码无效或已使用，请输入新的动态码",
    )
}

/// 在当前时间步及相邻两个时间步内验证六位 ASCII 数字。
///
/// 返回匹配且严格大于已消费计数的最大时间步。调用方须在持久层进行条件更新。
fn match_counter(seed: &[u8], code: &str, last_counter: i64) -> Result<Option<i64>, ApiError> {
    let digits = code.as_bytes();
    if digits.len() != 6 || digits.iter().any(|digit| !digit.is_ascii_digit()) {
        return Ok(None);
    }
    let code = digits
        .iter()
        .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(failure)?;
    let current = i64::try_from(now.as_secs() / STEP).map_err(failure)?;
    // 动态截断算法按标准使用 HMAC-SHA1。始终比较全部允许时间步，接受最高的未使用时间步。
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let mut accepted = -1;
    for counter in [
        current.saturating_sub(1),
        current,
        current.saturating_add(1),
    ] {
        let digest = hmac::sign(&key, &counter.to_be_bytes());
        let mac = digest.as_ref();
        let offset = usize::from(mac[mac.len() - 1] & 0x0f);
        let truncated = u32::from_be_bytes(mac[offset..offset + 4].try_into().map_err(failure)?);
        let expected = (truncated & 0x7fff_ffff) % MODULUS;
        let valid = expected.ct_eq(&code) & subtle::Choice::from(u8::from(counter > last_counter));
        accepted = i64::conditional_select(&accepted, &counter, valid);
    }
    Ok((accepted >= 0).then_some(accepted))
}
