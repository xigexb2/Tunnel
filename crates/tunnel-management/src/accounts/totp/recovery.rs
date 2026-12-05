//! 生成一次性恢复码，验证后按账号绑定代次执行消费或紧急重设。
//!
//! 创建时间：2026-12-05T15:55:12+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{LoginCode, limit_attempts};
use crate::{ApiError, failure, role_permissions::RolePermissions};
use axum::http::StatusCode;
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use tunnel_session::State;
use tunnel_storage::Account;
use zeroize::Zeroizing;

/// 每次启用双重验证签发的恢复码数量。
const CODE_COUNT: usize = 10;
/// 每枚恢复码独立获取的随机字节数。
const RANDOM_BYTES: usize = 16;
/// 无填充 Base32 编码后的字符数。
const BASE32_BYTES: usize = 26;

/// 绑定完成时一次性返回展示值，存储层只接收哈希。
pub(super) struct RecoveryCodes {
    pub(super) display: Vec<Zeroizing<String>>,
    pub(super) hashes: Vec<String>,
}

/// 生成可抄录的分组恢复码和相应的持久化哈希。
///
/// # Errors
///
/// 系统随机源不可用时返回 503。包括未完成条目在内的已生成明文在离开作用域时清零。
pub(super) fn generate() -> Result<RecoveryCodes, ApiError> {
    let random = SystemRandom::new();
    let mut codes = RecoveryCodes {
        display: Vec::with_capacity(CODE_COUNT),
        hashes: Vec::with_capacity(CODE_COUNT),
    };
    for _ in 0..CODE_COUNT {
        let mut secret = Zeroizing::new([0; RANDOM_BYTES]);
        random
            .fill(secret.as_mut())
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "无法生成恢复码"))?;
        let encoded = Zeroizing::new(BASE32_NOPAD.encode(secret.as_ref()));
        let mut display = Zeroizing::new(String::with_capacity(BASE32_BYTES + 4));
        for offset in [0, 5, 10, 15] {
            display.push_str(&encoded[offset..offset + 5]);
            display.push('-');
        }
        display.push_str(&encoded[20..]);
        codes.display.push(display);
        codes.hashes.push(hash(secret.as_ref()));
    }
    Ok(codes)
}

/// 以当前绑定的恢复码完成登录第二因素，或原子提交紧急解绑。
///
/// # Cancel safety
///
/// 登录后台任务继续执行直至恢复码写事务完成。响应丢失后，已消费的恢复码无法再次使用。
pub(super) async fn verify(
    state: &State,
    account: &Account,
    permissions: &RolePermissions,
    recovery_code: &str,
    reset_two_factor: bool,
) -> Result<LoginCode, ApiError> {
    let Some(factor) = state
        .db
        .account_totp(&account.username)
        .await
        .map_err(failure)?
    else {
        return Ok(LoginCode::Invalid);
    };
    limit_attempts(state, &account.username).await?;
    let Some(code_hash) = recovery_hash(recovery_code) else {
        return Ok(LoginCode::Invalid);
    };
    // 角色停用、账号修改和恢复码消费共用写锁，等待期间发生的授权变化不可消耗恢复码。
    let _guard = state.mapping_gate.write().await;
    let current = state.db.account(&account.username).await.map_err(failure)?;
    let Some(current) = current.filter(|row| row.enabled && row.revision == account.revision)
    else {
        return Ok(LoginCode::Invalid);
    };
    if !permissions.sign_in_allowed(&current).await {
        return Ok(LoginCode::Invalid);
    }
    if !reset_two_factor {
        return if state
            .db
            .consume_account_recovery_code(&account.username, factor.generation, &code_hash)
            .await
            .map_err(failure)?
        {
            state.history.operation(
                &account.username,
                &account.username,
                "use_recovery_code",
                "success",
            );
            Ok(LoginCode::Accepted)
        } else {
            Ok(LoginCode::Invalid)
        };
    }
    // 账号修订号在同一写事务内提升。连接中断时，登录后台任务仍会完成会话淘汰。
    if !state
        .db
        .recover_account_totp(
            &account.username,
            account.revision,
            factor.generation,
            &code_hash,
        )
        .await
        .map_err(failure)?
    {
        return Ok(LoginCode::Invalid);
    }
    state
        .sessions
        .lock()
        .await
        .retain(|_, session| session.username != account.username);
    state.history.operation(
        &account.username,
        &account.username,
        "recover_totp",
        "success",
    );
    Ok(LoginCode::Reset)
}

/// 规范化恢复码的可读分组和大小写，返回解码后的哈希。
///
/// 只接受 ASCII 空格和连字符作为分隔符，格式无效时返回无值。
fn recovery_hash(code: &str) -> Option<String> {
    if code.len() > 64 {
        return None;
    }
    let mut encoded = Zeroizing::new([0; BASE32_BYTES]);
    let mut position = 0;
    for byte in code.bytes() {
        if byte == b'-' || byte == b' ' {
            continue;
        }
        let byte = byte.to_ascii_uppercase();
        if !matches!(byte, b'A'..=b'Z' | b'2'..=b'7') {
            return None;
        }
        *encoded.get_mut(position)? = byte;
        position += 1;
    }
    if position != BASE32_BYTES {
        return None;
    }
    // 解码同时拒绝末字符的非规范填充值，同一恢复码始终映射到相同随机字节。
    let mut decoded = Zeroizing::new([0; RANDOM_BYTES]);
    if BASE32_NOPAD
        .decode_mut(encoded.as_ref(), decoded.as_mut())
        .ok()?
        != RANDOM_BYTES
    {
        return None;
    }
    Some(hash(decoded.as_ref()))
}

/// 将恢复码的 128 位随机字节转换成小写十六进制 SHA-256。
fn hash(code: &[u8]) -> String {
    HEXLOWER.encode(digest(&SHA256, code).as_ref())
}
