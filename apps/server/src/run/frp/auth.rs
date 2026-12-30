//! 校验 FRP 登录和附加验证范围，并管理控制流加密密钥。

use super::{Service, TransportOrigin, oidc::Verifier};
use anyhow::{Context, Result, ensure};
use std::{future::pending, sync::Arc};
use tunnel_frp::{Login, verify_auth_key};
use tunnel_management::compat_clients::FrpSettings;
use tunnel_session::DeviceUse;
use tunnel_storage::ClientType;
use uuid::Uuid;
use zeroize::Zeroizing;

/// 已验证的协议身份。设备登记守卫把并发吊销传递给控制及工作通道。
pub(super) enum Identity {
    Device {
        id: String,
        owner: String,
        guard: DeviceUse,
        token: Zeroizing<String>,
    },
    Legacy {
        subject: Option<String>,
        token: Arc<str>,
    },
}

impl Identity {
    pub(super) fn device(&self) -> Option<&str> {
        match self {
            Self::Device { id, .. } => Some(id),
            Self::Legacy { .. } => None,
        }
    }

    pub(super) fn token(&self) -> &str {
        match self {
            Self::Device { token, .. } => token,
            Self::Legacy { token, .. } => token,
        }
    }

    /// FRP 的私有访问列表比较账号，托管实例只能使用登记账号。
    pub(super) fn user<'a>(&'a self, legacy_user: &'a str) -> &'a str {
        match self {
            Self::Device { owner, .. } => owner,
            Self::Legacy { .. } => legacy_user,
        }
    }

    pub(super) fn can_replace(&self, previous: &Self) -> bool {
        match (self, previous) {
            (Self::Device { id, .. }, Self::Device { id: old, .. }) => id == old,
            (Self::Legacy { subject, .. }, Self::Legacy { subject: old, .. }) => subject == old,
            _ => false,
        }
    }

    pub(super) async fn revoked(&self) {
        match self {
            Self::Device { guard, .. } => guard.cancelled().await,
            Self::Legacy { .. } => pending().await,
        }
    }

    /// 登记和移交连接时同步复验，避免控制任务尚未被唤醒时接纳旧身份。
    pub(super) fn is_revoked(&self) -> bool {
        matches!(self, Self::Device { guard, .. } if guard.is_revoked())
    }

    pub(super) fn verify_scope(&self, auth: &Authenticator, time: i64, proof: &str) -> Result<()> {
        match self {
            Self::Device { token, .. } => {
                ensure!(verify_auth_key(token, time, proof), "FRP 客户端密钥无效")
            }
            Self::Legacy { subject, .. } => {
                ensure!(
                    auth.verify(time, proof)?.as_ref() == subject.as_ref(),
                    "FRP OIDC 主体不匹配"
                );
            }
        }
        Ok(())
    }
}

impl Service {
    /// 已登记的客户端 ID 只走对应类型的实例认证，任何设备校验失败都拒绝本次登录。
    pub(super) async fn identify(
        &self,
        login: &Login,
        origin: &TransportOrigin,
    ) -> Result<Identity> {
        let state = self.ingress.state();
        if let Ok(id) = Uuid::parse_str(&login.client_id) {
            let device = id.to_string();
            let guard = state.register_device_use(&device);
            if let Some(kind) = state.db.client_type(&device).await? {
                ensure!(
                    kind == ClientType::Frp && device == login.client_id,
                    "FRP 客户端类型或 ID 不匹配"
                );
                let certificate = origin
                    .peer_certificate
                    .as_ref()
                    .context("FRP 客户端缺少实例证书")?;
                ensure!(
                    self.settings.frp_client_fingerprint(id).await?.as_ref() == Some(certificate),
                    "FRP 客户端证书不匹配"
                );
                let cipher = state
                    .domain_key_cipher
                    .as_deref()
                    .context("FRP 客户端密钥不可用")?;
                let (owner, token) = state
                    .db
                    .compat_client_key(cipher, &device, kind)
                    .await?
                    .context("FRP 客户端未启用")?;
                ensure!(
                    verify_auth_key(&token, login.timestamp, &login.privilege_key),
                    "FRP 客户端密钥无效"
                );
                ensure!(!guard.is_revoked(), "FRP 客户端已被撤销");
                return Ok(Identity::Device {
                    id: device,
                    owner,
                    token,
                    guard,
                });
            }
        }
        ensure!(origin.cert_trusted_for_legacy, "FRP 证书不符合入口认证要求");
        let subject = self.auth.verify(login.timestamp, &login.privilege_key)?;
        Ok(Identity::Legacy {
            subject,
            token: self.auth.key.clone(),
        })
    }
}

pub(super) struct Authenticator {
    key: Arc<str>,
    oidc: Option<(Verifier, Option<String>)>,
}

impl Authenticator {
    /// 根据保存的令牌和 OIDC 策略构造登录验证器及控制流密钥。
    pub(super) fn from_settings(settings: &FrpSettings) -> Result<Self> {
        let token = settings.auth_token.as_ref().map(|token| token.as_str());
        ensure!(
            token.is_none_or(|value| !value.trim().is_empty()),
            "FRP token 不能为空"
        );
        let oidc = match &settings.auth_oidc_json {
            Some(policy) => {
                let subject = settings.auth_oidc_subject.clone();
                ensure!(
                    subject
                        .as_deref()
                        .is_none_or(|value| !value.trim().is_empty()),
                    "FRP OIDC 主体不能为空"
                );
                Some((Verifier::from_policy(policy.as_str())?, subject))
            }
            None => {
                ensure!(
                    settings.auth_oidc_subject.is_none(),
                    "配置 FRP OIDC 主体时须同时配置 OIDC 验证策略"
                );
                None
            }
        };
        Ok(Self {
            key: Arc::from(token.unwrap_or("")),
            oidc,
        })
    }

    pub(super) fn verify(&self, timestamp: i64, credential: &str) -> Result<Option<String>> {
        if let Some((verifier, expected)) = &self.oidc {
            let subject = verifier.verify(credential)?;
            ensure!(
                expected
                    .as_ref()
                    .is_none_or(|expected| expected == &subject),
                "FRP OIDC 凭据主体未授权"
            );
            return Ok(Some(subject));
        }
        ensure!(
            !self.key.is_empty() && verify_auth_key(&self.key, timestamp, credential),
            "FRP token 校验失败"
        );
        Ok(None)
    }
}
