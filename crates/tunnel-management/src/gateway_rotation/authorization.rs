//! 网关级轮换使用平台会话、资源授权及独立认证器验证码。

use crate::{ApiError, accounts, failure, write_guard};
use anyhow::{Context, Result, ensure};
use axum::http::{HeaderMap, StatusCode, header};
use data_encoding::BASE32_NOPAD;
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{sync::Mutex, time::Instant};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;
use zeroize::Zeroizing;

const MAX_FILE_BYTES: u64 = 32 * 1024;
const MAX_OPERATORS: usize = 64;
const MAX_ATTEMPTS: u8 = 5;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(30);
const TOTP_PERIOD: i64 = 30;
const TOTP_DIGITS: u32 = 1_000_000;

/// 轮换写权限可分别授予叶证书操作、计划修改、信任链、包装密钥和通信口令。
#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Resource {
    GatewayLeaf,
    GatewayPolicy,
    PkiTrust,
    WrappingKey,
    TransportToken,
}

impl Resource {
    const ALL: [Self; 5] = [
        Self::GatewayLeaf,
        Self::GatewayPolicy,
        Self::PkiTrust,
        Self::WrappingKey,
        Self::TransportToken,
    ];
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    operators: Vec<OperatorConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorConfig {
    username: String,
    totp_secret: String,
    resources: Vec<Resource>,
}

struct Operator {
    credential_id: String,
    key: hmac::Key,
    resources: BTreeSet<Resource>,
    attempts: Mutex<Attempts>,
}

struct Attempts {
    started: Instant,
    used: u8,
}

#[derive(Serialize)]
pub(super) struct Capability {
    resource: Resource,
    configured: bool,
    authorized: bool,
    reason: Option<&'static str>,
}

/// 指定受限文件时在监听前完成校验。授权保存在本节点内，验证码使用记录由数据库共享。
#[derive(Clone, Default)]
pub struct RotationAuthorization(Arc<BTreeMap<String, Operator>>);

impl RotationAuthorization {
    pub async fn load(path: Option<PathBuf>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        tokio::task::spawn_blocking(move || Self::read(path.as_path())).await?
    }

    fn read(path: &Path) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(path)
                .context("无法检查轮换授权文件")?
                .is_file(),
            "轮换授权文件必须是普通文件"
        );
        let file = File::open(path).context("无法打开轮换授权文件")?;
        let metadata = file.metadata().context("无法检查轮换授权文件")?;
        ensure!(metadata.is_file(), "轮换授权文件必须是普通文件");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "轮换授权文件只能由服务账号访问"
            );
        }
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("无法读取轮换授权文件")?;
        ensure!(
            bytes.len() as u64 <= MAX_FILE_BYTES,
            "轮换授权文件超过 32 KiB"
        );
        let Config { operators } = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("轮换授权文件的 JSON 配置无效"))?;
        ensure!(
            (1..=MAX_OPERATORS).contains(&operators.len()),
            "轮换授权文件必须包含 1 至 64 个账号"
        );
        let mut loaded = BTreeMap::new();
        let mut identifiers = BTreeSet::new();
        for OperatorConfig {
            username,
            totp_secret,
            resources,
        } in operators
        {
            let totp_secret = Zeroizing::new(totp_secret);
            ensure!(
                (3..=40).contains(&username.len())
                    && username.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b'_')
                    }),
                "轮换授权账号名称格式无效"
            );
            ensure!(
                (32..=103).contains(&totp_secret.len()),
                "轮换认证器密钥必须为 20 至 64 字节的无填充 Base32"
            );
            let secret = Zeroizing::new(
                BASE32_NOPAD
                    .decode(totp_secret.as_bytes())
                    .map_err(|_| anyhow::anyhow!("轮换认证器密钥 Base32 格式无效"))?,
            );
            ensure!(
                (20..=64).contains(&secret.len()),
                "轮换认证器密钥必须为 20 至 64 字节"
            );
            let credential_id = tunnel_pki::fingerprint(&secret);
            ensure!(
                identifiers.insert(credential_id.clone()),
                "轮换账号不能共享认证器密钥"
            );
            let resource_count = resources.len();
            let resources = resources.into_iter().collect::<BTreeSet<_>>();
            ensure!(
                !resources.is_empty() && resources.len() == resource_count,
                "轮换授权至少需要一个资源，且资源不能重复"
            );
            let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
            let operator = Operator {
                credential_id,
                key,
                resources,
                attempts: Mutex::new(Attempts {
                    started: Instant::now(),
                    used: 0,
                }),
            };
            ensure!(
                loaded.insert(username, operator).is_none(),
                "轮换授权账号重复配置"
            );
        }
        Ok(Self(Arc::new(loaded)))
    }

    pub(super) fn capabilities(&self, username: &str) -> Vec<Capability> {
        let configured = !self.0.is_empty();
        Resource::ALL
            .into_iter()
            .map(|resource| {
                let authorized = self
                    .0
                    .get(username)
                    .is_some_and(|operator| operator.resources.contains(&resource));
                Capability {
                    resource,
                    configured,
                    authorized,
                    reason: if !configured {
                        Some("服务端尚未配置轮换操作的动态验证码")
                    } else if !authorized {
                        Some("当前账号无权执行此操作")
                    } else {
                        None
                    },
                }
            })
            .collect()
    }

    pub(super) async fn verify(
        &self,
        state: &State,
        headers: &HeaderMap,
        account: &Account,
        resource: Resource,
        password: crate::credential_input::Password,
        code: &str,
    ) -> Result<(), ApiError> {
        write_guard(headers)?;
        let operator = self
            .0
            .get(&account.username)
            .filter(|operator| operator.resources.contains(&resource))
            .ok_or(ApiError(
                StatusCode::FORBIDDEN,
                if self.0.is_empty() {
                    "服务端尚未配置轮换操作的动态验证码"
                } else {
                    "当前账号无权执行此操作"
                },
            ))?;
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ApiError(StatusCode::BAD_REQUEST, "请输入 6 位动态验证码"));
        }
        let permit = state
            .login_gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "身份校验繁忙，请稍后重试"))?;
        let password = Zeroizing::new(password);
        let expected = account.password.clone();
        // 即使请求断开，密码校验也继续持有计算许可，直到阻塞任务退出。
        let valid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            accounts::verify(&expected, &password)
        })
        .await
        .map_err(failure)?;
        if !valid {
            tokio::time::sleep(Duration::from_millis(350)).await;
            return Err(ApiError(StatusCode::FORBIDDEN, "当前密码或验证码不正确"));
        }
        let current = rotation_account(state, headers).await?;
        if current.username != account.username || current.revision != account.revision {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "登录状态已变化，请重新登录",
            ));
        }
        operator.admit_attempt().await?;
        let rejected = || {
            ApiError(
                StatusCode::FORBIDDEN,
                "当前密码或验证码不正确或验证码已使用",
            )
        };
        let step = operator.verify_code(code).ok_or_else(rejected)?;
        if !state
            .db
            .consume_rotation_verification(&operator.credential_id, step)
            .await
            .map_err(failure)?
        {
            return Err(rejected());
        }
        Ok(())
    }
}

impl Operator {
    async fn admit_attempt(&self) -> Result<(), ApiError> {
        let mut attempts = self.attempts.lock().await;
        if attempts.started.elapsed() >= ATTEMPT_WINDOW {
            attempts.started = Instant::now();
            attempts.used = 0;
        }
        if attempts.used >= MAX_ATTEMPTS {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "验证码尝试次数过多，请稍后重试",
            ));
        }
        attempts.used += 1;
        Ok(())
    }

    fn verify_code(&self, code: &str) -> Option<i64> {
        let current = tunnel_pki::now().div_euclid(TOTP_PERIOD);
        let mut matched = None;
        // 使用 RFC 6238 的 30 秒时段，容许设备时钟前后偏差一个时段。
        for step in (current - 1).max(0)..=current + 1 {
            let tag = hmac::sign(&self.key, &step.to_be_bytes());
            let bytes = tag.as_ref();
            let offset = usize::from(bytes[19] & 0x0f);
            let value = u32::from_be_bytes([
                bytes[offset] & 0x7f,
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]) % TOTP_DIGITS;
            let expected = format!("{value:06}");
            if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
                matched = Some(step);
            }
        }
        matched
    }
}

pub(super) async fn rotation_account(
    state: &State,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    if headers.contains_key(header::AUTHORIZATION) || headers.contains_key("x-xigexb-project") {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "网关轮换需要平台运维登录会话",
        ));
    }
    accounts::check_permission(
        accounts::session_account(state, headers).await?,
        Permission::Maintenance,
    )
}
