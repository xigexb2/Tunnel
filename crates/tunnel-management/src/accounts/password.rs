//! 管理账号的 Argon2id 存储参数和历史密码验证

use crate::{ApiError, credential_input::Password, failure};
use anyhow::Result;
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::{SaltString, rand_core::OsRng},
};
use axum::http::StatusCode;
use tunnel_storage::{Account, Database};

const MEMORY_KIB: u32 = 128 * 1024;
const ITERATIONS: u32 = 8;
const LANES: u32 = 2;
const OUTPUT_BYTES: usize = 32;
const PARAMS: Params = match Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(OUTPUT_BYTES)) {
    Ok(params) => params,
    Err(_) => panic!("管理账号密码散列参数无效"),
};

pub fn hash(value: &str) -> Result<String> {
    anyhow::ensure!((12..=256).contains(&value.len()), "密码需要 12–256 字节");
    hash_verified(value)
}

fn hash_verified(value: &str) -> Result<String> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, PARAMS)
        .hash_password(value.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow::anyhow!("{error}"))
}

fn verified_hash<'a>(hash: &'a str, supplied: &str) -> Option<PasswordHash<'a>> {
    if supplied.len() > 256 {
        return None;
    }
    let hash = PasswordHash::new(hash).ok()?;
    // 验证使用 PHC 自带的算法和参数，兼容历史账号
    Argon2::default()
        .verify_password(supplied.as_bytes(), &hash)
        .ok()?;
    Some(hash)
}

pub(crate) fn verify(hash: &str, supplied: &str) -> bool {
    verified_hash(hash, supplied).is_some()
}

/// 不存在或已停用的账号同样完成有界的 Argon2id 计算。
pub(super) async fn mask_missing_account(supplied: Password) -> Result<(), ApiError> {
    if supplied.len() > 256 {
        return Ok(());
    }
    tokio::task::spawn_blocking(move || hash_verified(&supplied).map(|_| ()))
        .await
        .map_err(failure)?
        .map_err(failure)
}

enum Verification {
    Rejected,
    Verified(Option<String>),
}

fn verify_for_login(hash: &str, supplied: &str) -> Verification {
    let Some(hash) = verified_hash(hash, supplied) else {
        return Verification::Rejected;
    };
    let meets_policy = hash.algorithm == Algorithm::Argon2id.ident()
        && hash.version == Some(Version::V0x13.into())
        && hash
            .params
            .get_decimal("m")
            .is_some_and(|cost| cost >= MEMORY_KIB)
        && hash
            .params
            .get_decimal("t")
            .is_some_and(|cost| cost >= ITERATIONS)
        && hash
            .params
            .get_decimal("p")
            .is_some_and(|lanes| lanes >= LANES)
        && hash.hash.is_some_and(|value| value.len() >= OUTPUT_BYTES);
    let upgraded = if meets_policy {
        None
    } else {
        hash_verified(supplied)
            .inspect_err(|error| tracing::warn!(%error, "历史账号密码散列升级失败"))
            .ok()
    };
    Verification::Verified(upgraded)
}

/// 调用方在整个验证任务结束前持有密码计算许可
pub(super) async fn verify_and_upgrade(
    database: &Database,
    account: &Account,
    supplied: Password,
) -> Result<bool, ApiError> {
    let snapshot = account.password.clone();
    let verified = tokio::task::spawn_blocking(move || verify_for_login(&snapshot, &supplied))
        .await
        .map_err(failure)?;
    let Verification::Verified(upgraded) = verified else {
        return Ok(false);
    };
    if let Some(upgraded) = upgraded {
        match database.rehash_password(account, &upgraded).await {
            Ok(true) => {}
            Ok(false) => {
                let current = database.account(&account.username).await.map_err(failure)?;
                if !current.is_some_and(|row| row.enabled && row.revision == account.revision) {
                    return Err(ApiError(StatusCode::CONFLICT, "账号已更新，请重新登录"));
                }
            }
            Err(error) => tracing::warn!(%error, "历史账号密码散列保存失败"),
        }
    }
    Ok(true)
}
