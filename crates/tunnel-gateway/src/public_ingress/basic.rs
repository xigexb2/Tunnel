//! HTTP 和 TCPMUX 入口共用 Basic 凭据解析与有界密码验证

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::{sync::Semaphore, task::spawn_blocking, time::timeout};
use tunnel_storage::PublicRoute;

const MAX_USERNAME_BYTES: usize = 128;
const MAX_PASSWORD_BYTES: usize = 256;
const MAX_BASIC_BYTES: usize = 4 * (MAX_USERNAME_BYTES + 1 + MAX_PASSWORD_BYTES).div_ceil(3);
static VERIFICATION_SLOTS: Semaphore = Semaphore::const_new(4);

pub(super) struct Credentials {
    pub username: String,
    password: Vec<u8>,
}

/// 只从入口协议指定的认证头解析用户名和密码
pub(super) fn credentials(header: &[u8]) -> Option<Credentials> {
    let header = std::str::from_utf8(header).ok()?;
    let (scheme, encoded) = header.split_once(' ')?;
    let encoded = encoded.trim_start_matches(' ');
    if !scheme.eq_ignore_ascii_case("basic") || encoded.len() > MAX_BASIC_BYTES {
        return None;
    }
    let mut decoded = STANDARD.decode(encoded).ok()?;
    let colon = decoded.iter().position(|&byte| byte == b':')?;
    let password = decoded.split_off(colon + 1);
    decoded.pop();
    let username = String::from_utf8(decoded).ok()?;
    if username.len() > MAX_USERNAME_BYTES
        || username.chars().any(char::is_control)
        || password.len() > MAX_PASSWORD_BYTES
    {
        return None;
    }
    Some(Credentials { username, password })
}

/// 凭据与路由归属匹配后才执行散列，运行中的验证持有共享名额直到结束
pub(super) async fn check(route: &PublicRoute, credentials: Option<Credentials>) -> Result<bool> {
    let (username, password_hash) = match (&route.config.username, &route.password_hash) {
        (None, None) => return Ok(true),
        (Some(username), Some(password_hash)) => (username, password_hash),
        _ => return Err(anyhow!("入口认证配置不完整")),
    };
    let Some(credentials) = credentials.filter(|claim| claim.username == *username) else {
        return Ok(false);
    };
    let permit = VERIFICATION_SLOTS.try_acquire().context("入口认证繁忙")?;
    let password_hash = password_hash.clone();
    timeout(
        Duration::from_secs(5),
        spawn_blocking(move || {
            let _permit = permit;
            let hash =
                PasswordHash::new(&password_hash).map_err(|_| anyhow!("入口认证配置无效"))?;
            match Argon2::default().verify_password(&credentials.password, &hash) {
                Ok(()) => Ok(true),
                Err(argon2::password_hash::Error::PasswordInvalid) => Ok(false),
                Err(_) => Err(anyhow!("入口认证散列无法验证")),
            }
        }),
    )
    .await
    .context("入口认证超时")??
}
