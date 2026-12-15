//! 将域名的外部账户绑定和自定义私钥与 DNS 凭据分开加密，配置响应只暴露存在性。

use crate::ApiError;
use anyhow::{Context, Result, ensure};
use axum::http::StatusCode;
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::Semaphore;
use tunnel_session::State;
use tunnel_storage::{AcmeOptions, DomainAcmePolicy, PublicDomain};
use zeroize::Zeroizing;

const MAX_KEY_BYTES: usize = 16 * 1024;
static KEY_SLOTS: Semaphore = Semaphore::const_new(4);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeEab {
    pub kid: Zeroizing<String>,
    pub hmac: Zeroizing<String>,
}

impl AcmeEab {
    /// 拒绝控制字符和无效的无填充 Base64URL 密钥，错误不包含输入内容。
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=256).contains(&self.kid.len())
                && self.kid.bytes().all(|byte| byte.is_ascii_graphic()),
            "外部账户标识必须是 1–256 个可见 ASCII 字符"
        );
        ensure!(
            (1..=1024).contains(&self.hmac.len())
                && BASE64URL_NOPAD
                    .decode(self.hmac.as_bytes())
                    .map(Zeroizing::new)
                    .is_ok(),
            "外部账户密钥必须是有效的无填充 Base64URL"
        );
        Ok(())
    }
}

/// 省略表示允许保留同一机构的绑定，显式空值表示删除绑定。
pub(super) fn present<'de, D: Deserializer<'de>>(
    value: D,
) -> Result<Option<Option<AcmeEab>>, D::Error> {
    Option::deserialize(value).map(Some)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Secrets {
    pub(super) eab: Option<AcmeEab>,
    pub(super) key: Option<Zeroizing<String>>,
}

impl Secrets {
    pub(super) fn open(
        state: &State,
        owner: &str,
        host: &str,
        policy: &DomainAcmePolicy,
    ) -> Result<Self> {
        if policy.sealed_secrets.is_empty() {
            return Ok(Self::default());
        }
        let cipher = state
            .domain_key_cipher
            .as_ref()
            .context("域名凭据保护不可用")?;
        let json = cipher.open_domain_acme_secrets(
            owner,
            host,
            &policy.options,
            &policy.sealed_secrets,
        )?;
        Ok(serde_json::from_str(&json)?)
    }

    fn seal(&self, state: &State, domain: &PublicDomain, options: &AcmeOptions) -> Result<String> {
        if self.eab.is_none() && self.key.is_none() {
            return Ok(String::new());
        }
        let cipher = state
            .domain_key_cipher
            .as_ref()
            .context("域名凭据保护不可用")?;
        let plaintext = Zeroizing::new(serde_json::to_string(self)?);
        cipher.seal_domain_acme_secrets(&domain.owner, &domain.host, options, &plaintext)
    }
}

/// 密钥解析可能涉及大位数 RSA，限制并发且不占用异步工作线程。
pub(super) async fn checked_key(
    key: Zeroizing<String>,
    options: &AcmeOptions,
) -> Result<Zeroizing<String>, ApiError> {
    let invalid = || {
        ApiError(
            StatusCode::BAD_REQUEST,
            "私钥格式无效或实际算法与选择不一致",
        )
    };
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(invalid());
    }
    let slot = KEY_SLOTS
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "私钥检查繁忙，请稍后重试"))?;
    let (actual, key) = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        (tunnel_gateway::business_key_algorithm(&key), key)
    })
    .await
    .map_err(super::api::internal)?;
    if actual.map_err(|_| invalid())? != options.key_algorithm {
        return Err(invalid());
    }
    Ok(key)
}

/// 始终按证书指纹读取私钥，证书已被替换时拒绝复用陈旧材料。
pub(super) async fn installed_key(
    state: &State,
    domain: &PublicDomain,
) -> Result<Zeroizing<String>> {
    let fingerprint = &domain
        .certificate
        .as_ref()
        .context("未安装域名证书")?
        .fingerprint;
    let material = state
        .db
        .domain_certificate_material(&domain.host, &domain.owner, fingerprint)
        .await?
        .context("域名证书已经变更")?;
    let cipher = state
        .domain_key_cipher
        .as_ref()
        .context("域名凭据保护不可用")?;
    let pem = cipher.open_domain_key(
        &domain.owner,
        &domain.host,
        fingerprint,
        &material.sealed_key,
    )?;
    Ok(Zeroizing::new(std::str::from_utf8(&pem)?.to_owned()))
}

pub(super) async fn prepare(
    state: &State,
    domain: &PublicDomain,
    existing: Option<&DomainAcmePolicy>,
    options: &AcmeOptions,
    eab: Option<Option<AcmeEab>>,
    key: Option<Zeroizing<String>>,
) -> Result<String, ApiError> {
    let invalid = |message| ApiError(StatusCode::BAD_REQUEST, message);
    let same_authority = options
        .authority
        .as_ref()
        .zip(existing.and_then(|p| p.options.authority.as_ref()))
        .is_some_and(|(new, old)| {
            new.issuer == old.issuer && new.directory_url == old.directory_url
        });
    let reuse_eab = same_authority && eab.is_none();
    let reuse_key = options.key_source == "custom"
        && key.is_none()
        && existing.is_some_and(|p| p.options.key_source == "custom");
    let previous = match existing {
        Some(policy) if reuse_eab || reuse_key => {
            Secrets::open(state, &domain.owner, &domain.host, policy)
                .map_err(super::api::internal)?
        }
        _ => Secrets::default(),
    };
    let eab = if reuse_eab {
        previous.eab
    } else {
        eab.flatten()
    };
    if let Some(binding) = &eab {
        let Some(authority) = &options.authority else {
            return Err(invalid("继承全局签发机构时不能设置域名外部账户绑定"));
        };
        if matches!(
            authority.issuer.as_str(),
            "letsencrypt" | "letsencrypt_staging"
        ) {
            return Err(invalid("该签发机构不支持 EAB"));
        }
        binding
            .validate()
            .map_err(|_| invalid("外部账户标识或密钥格式无效"))?;
    } else if options
        .authority
        .as_ref()
        .is_some_and(|value| value.requires_eab())
    {
        return Err(invalid("该签发机构需要外部账户绑定"));
    }
    let key = match options.key_source.as_str() {
        "custom" => {
            let key = key
                .or(previous.key)
                .ok_or_else(|| invalid("请提供自定义私钥"))?;
            Some(checked_key(key, options).await?)
        }
        _ if key.is_some() => return Err(invalid("只有自定义密钥模式可以提交私钥")),
        "reuse" => {
            let key = installed_key(state, domain)
                .await
                .map_err(|_| invalid("没有可以复用的当前域名私钥"))?;
            checked_key(key, options).await?;
            None
        }
        _ => None,
    };
    Secrets { eab, key }
        .seal(state, domain, options)
        .map_err(super::api::internal)
}
