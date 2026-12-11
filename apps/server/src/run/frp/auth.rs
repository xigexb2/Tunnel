//! 校验 FRP 登录和附加验证范围，并管理控制流加密密钥。

use super::oidc::Verifier;
use anyhow::{Result, ensure};
use std::sync::Arc;
use tunnel_frp::verify_auth_key;
use tunnel_management::compat_clients::FrpSettings;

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
                ensure!(
                    !settings.enabled || token.is_some(),
                    "启用 FRP 时须配置 token 或 OIDC 验证策略"
                );
                None
            }
        };
        Ok(Self {
            key: Arc::from(token.unwrap_or("")),
            oidc,
        })
    }

    pub(super) fn key(&self) -> Arc<str> {
        self.key.clone()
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
            verify_auth_key(&self.key, timestamp, credential),
            "FRP token 校验失败"
        );
        Ok(None)
    }
}
