//! 校验 FRP 登录和附加验证范围，并管理控制流加密密钥。

use super::{FrpArgs, oidc::Verifier};
use anyhow::{Result, ensure};
use std::sync::Arc;
use tunnel_frp::verify_auth_key;

pub(super) struct Authenticator {
    key: Arc<str>,
    oidc: Option<(Verifier, Option<String>)>,
}

impl Authenticator {
    pub(super) fn load(args: &FrpArgs) -> Result<Self> {
        let token = args.token()?;
        let oidc = match &args.frp_auth_oidc_file {
            Some(path) => {
                let subject = args.frp_auth_oidc_subject.clone();
                ensure!(
                    subject.as_deref().is_none_or(|value| !value.is_empty()),
                    "FRP OIDC 主体不能为空"
                );
                Some((Verifier::load(path)?, subject))
            }
            None => {
                ensure!(
                    args.frp_auth_oidc_subject.is_none(),
                    "--frp-auth-oidc-subject 需要同时配置 --frp-auth-oidc-file"
                );
                ensure!(
                    token.is_some(),
                    "FRP token 验证需要配置 frp_auth_token 或 --frp-auth-token-file"
                );
                None
            }
        };
        Ok(Self {
            key: token.unwrap_or_else(|| Arc::from("")),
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
