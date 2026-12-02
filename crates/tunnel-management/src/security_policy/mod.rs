//! 本节点管理入口的实时安全策略和版本校验

mod persistence;

use crate::{
    ApiError, LoginIpBans,
    login_ip_bans::{DEFAULT_LOGIN_BAN_CAPACITY, MAX_LOGIN_BAN_CAPACITY},
};
use anyhow::{Context, Result, ensure};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{Mutex, RwLock};

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct SecuritySettings {
    pub captcha_after_failures: u8,
    pub lock_after_failures: u8,
    pub ip_lock_seconds: u64,
    pub max_ip_locks: u32,
    pub password_min_bytes: usize,
    pub password_max_bytes: usize,
    pub require_uppercase: bool,
    pub require_lowercase: bool,
    pub require_digit: bool,
    pub require_symbol: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            captcha_after_failures: 5,
            lock_after_failures: 11,
            ip_lock_seconds: 30 * 24 * 60 * 60,
            max_ip_locks: DEFAULT_LOGIN_BAN_CAPACITY as u32,
            password_min_bytes: 12,
            password_max_bytes: 256,
            require_uppercase: false,
            require_lowercase: false,
            require_digit: false,
            require_symbol: false,
        }
    }
}

impl SecuritySettings {
    fn validate(self) -> Result<()> {
        ensure!(
            self.captcha_after_failures >= 1
                && self.captcha_after_failures < self.lock_after_failures
                && self.lock_after_failures <= 100,
            "验证码阈值必须小于封禁阈值，且封禁阈值不能超过 100 次"
        );
        ensure!(
            (60..=31_536_000).contains(&self.ip_lock_seconds),
            "IP 封禁时长必须为 60 至 31536000 秒"
        );
        ensure!(
            (1..=MAX_LOGIN_BAN_CAPACITY).contains(&(self.max_ip_locks as usize)),
            "IP 封禁容量必须为 1 至 {MAX_LOGIN_BAN_CAPACITY} 条"
        );
        ensure!(
            self.password_min_bytes >= 12
                && self.password_min_bytes <= self.password_max_bytes
                && self.password_max_bytes <= 256,
            "密码长度必须在 12 至 256 字节内"
        );
        Ok(())
    }

    fn validate_password(self, password: &str) -> Result<(), ApiError> {
        let reject = |message| ApiError(StatusCode::BAD_REQUEST, message);
        if !(self.password_min_bytes..=self.password_max_bytes).contains(&password.len()) {
            return Err(reject("密码长度不符合安全策略"));
        }
        if self.require_uppercase && !password.chars().any(char::is_uppercase) {
            return Err(reject("密码必须包含大写字母"));
        }
        if self.require_lowercase && !password.chars().any(char::is_lowercase) {
            return Err(reject("密码必须包含小写字母"));
        }
        if self.require_digit && !password.bytes().any(|byte| byte.is_ascii_digit()) {
            return Err(reject("密码必须包含数字"));
        }
        if self.require_symbol
            && !password.chars().any(|character| {
                !character.is_alphanumeric()
                    && !character.is_whitespace()
                    && !character.is_control()
            })
        {
            return Err(reject("密码必须包含符号"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub struct SecurityPolicyDocument {
    #[serde(with = "revision_text")]
    pub revision: u64,
    #[serde(flatten)]
    pub settings: SecuritySettings,
}

mod revision_text {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        revision: &u64,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(revision)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<u64, D::Error> {
        String::deserialize(input)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone)]
pub struct SecurityPolicy(Arc<Inner>);

struct Inner {
    path: PathBuf,
    document: RwLock<SecurityPolicyDocument>,
    update: Mutex<()>,
}

impl SecurityPolicy {
    pub async fn open(data: &Path) -> Result<Self> {
        let path = data.join("login-security.json");
        let read_path = path.clone();
        let document = tokio::task::spawn_blocking(move || persistence::load(&read_path))
            .await
            .context("读取管理入口安全策略任务失败")??;
        document.settings.validate()?;
        Ok(Self(Arc::new(Inner {
            path,
            document: RwLock::new(document),
            update: Mutex::new(()),
        })))
    }

    pub(crate) async fn document(&self) -> Result<SecurityPolicyDocument, ApiError> {
        Ok(*self.0.document.read().await)
    }

    pub(crate) async fn get(&self) -> Result<SecuritySettings, ApiError> {
        Ok(self.settings().await)
    }

    pub async fn settings(&self) -> SecuritySettings {
        self.0.document.read().await.settings
    }

    pub(crate) async fn validate_password(&self, password: &str) -> Result<(), ApiError> {
        self.settings().await.validate_password(password)
    }

    pub(crate) async fn update(
        &self,
        bans: &LoginIpBans,
        expected: u64,
        settings: SecuritySettings,
    ) -> Result<SecurityPolicyDocument, ApiError> {
        settings.validate().map_err(|error| {
            tracing::debug!(%error, "管理入口安全策略校验失败");
            ApiError(StatusCode::BAD_REQUEST, "安全策略参数超出允许范围")
        })?;
        let policy = self.clone();
        let bans = bans.clone();
        // 客户端取消时，独立任务仍完成已经开始的策略持久化和容量应用
        tokio::spawn(async move { policy.commit(&bans, expected, settings).await })
            .await
            .map_err(crate::failure)?
    }

    async fn commit(
        &self,
        bans: &LoginIpBans,
        expected: u64,
        settings: SecuritySettings,
    ) -> Result<SecurityPolicyDocument, ApiError> {
        let _update = self
            .0
            .update
            .try_lock()
            .map_err(|_| ApiError(StatusCode::CONFLICT, "安全策略正在更新，请稍后重试"))?;
        let current = self.document().await?;
        if current.revision != expected {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "安全策略已更新，请刷新后重试",
            ));
        }
        let document = SecurityPolicyDocument {
            revision: expected
                .checked_add(1)
                .ok_or(ApiError(StatusCode::CONFLICT, "安全策略版本已达上限"))?,
            settings,
        };
        self.save(document).await?;
        if current.settings.max_ip_locks != settings.max_ip_locks
            && let Err(error) = bans.set_capacity(settings.max_ip_locks as usize).await
        {
            tracing::error!(%error, "管理入口封禁容量应用失败");
            // 封禁记录替换失败时恢复旧策略，避免持久化与运行状态分离
            if self.save(current).await.is_err() {
                *self.0.document.write().await = document;
            }
            return Err(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "封禁容量应用失败，请刷新后重试",
            ));
        }
        *self.0.document.write().await = document;
        Ok(document)
    }

    async fn save(&self, document: SecurityPolicyDocument) -> Result<(), ApiError> {
        let path = self.0.path.clone();
        tokio::task::spawn_blocking(move || persistence::save(&path, document))
            .await
            .map_err(crate::failure)?
            .map_err(|error| {
                tracing::error!(%error, "管理入口安全策略写入失败");
                ApiError(StatusCode::SERVICE_UNAVAILABLE, "暂时无法保存安全策略")
            })
    }
}
