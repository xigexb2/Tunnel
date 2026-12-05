//! 管理账号的 Argon2id 密码散列和校验。

use crate::{ApiError, credential_input::Password, failure};
use anyhow::Result;
use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::{Salt, SaltString, rand_core::OsRng},
};
use tunnel_storage::Account;

const MEMORY_KIB: u32 = 128 * 1024;
const ITERATIONS: u32 = 8;
const LANES: u32 = 2;
const OUTPUT_BYTES: usize = 32;
const MIN_SALT_BYTES: usize = 8;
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

fn current_hash(hash: &str) -> Option<PasswordHash<'_>> {
    let hash = PasswordHash::new(hash).ok()?;
    (hash.algorithm == Algorithm::Argon2id.ident()
        && hash.version == Some(Version::V0x13.into())
        && hash.params.iter().count() == 3
        && hash.params.get_decimal("m") == Some(MEMORY_KIB)
        && hash.params.get_decimal("t") == Some(ITERATIONS)
        && hash.params.get_decimal("p") == Some(LANES)
        && hash.salt.is_some_and(|salt| {
            salt.decode_b64(&mut [0; Salt::MAX_LENGTH])
                .is_ok_and(|bytes| bytes.len() >= MIN_SALT_BYTES)
        })
        && hash.hash.is_some_and(|output| output.len() == OUTPUT_BYTES))
    .then_some(hash)
}

fn verify_current(hash: &PasswordHash<'_>, supplied: &str) -> bool {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, PARAMS)
        .verify_password(supplied.as_bytes(), hash)
        .is_ok()
}

pub(crate) fn verify(hash: &str, supplied: &str) -> bool {
    supplied.len() <= 256 && current_hash(hash).is_some_and(|hash| verify_current(&hash, supplied))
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

/// 调用方在整个验证任务结束前持有密码计算许可。
pub(super) async fn verify_login(account: &Account, supplied: Password) -> Result<bool, ApiError> {
    if supplied.len() > 256 {
        return Ok(false);
    }
    let snapshot = account.password.clone();
    tokio::task::spawn_blocking(move || match current_hash(&snapshot) {
        Some(hash) => Ok::<_, anyhow::Error>(verify_current(&hash, &supplied)),
        None => {
            // 散列无效的账号仍执行固定成本计算，避免通过耗时识别账号状态。
            hash_verified(&supplied)?;
            Ok(false)
        }
    })
    .await
    .map_err(failure)?
    .map_err(failure)
}
