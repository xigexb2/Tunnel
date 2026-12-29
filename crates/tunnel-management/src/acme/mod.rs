//! 管理独立SSL证书与公网域名的 ACME HTTP-01 和 DNS-01 签发及续签。

use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};
use tunnel_storage::{
    AcmeAuthority, AcmeOptions, DomainAcmeFailure, DomainAcmeLog, DomainAcmeProvider,
};
use zeroize::Zeroizing;

mod api;
mod certificate;
pub(crate) mod choices;
pub(crate) mod credentials_shared;
mod global;
mod logs;
mod order;
mod secrets;
mod worker;
pub(super) use api::router;
pub(crate) use api::valid_email;
pub(crate) use choices::credential_choices;
pub use secrets::AcmeEab;
pub use worker::run;

#[derive(Clone, Copy, Default)]
pub struct Availability(pub bool);

pub type IssueError = DomainAcmeFailure;

/// 后台任务只在签发期间持有解密后的凭据，HTTP-01 使用空凭据。
pub struct IssueRequest {
    pub host: String,
    pub email: String,
    pub provider: DomainAcmeProvider,
    pub credentials: Credentials,
    /// 执行时已解析当前全局默认机构或域名覆盖值。
    pub options: AcmeOptions,
    pub eab: Option<AcmeEab>,
    pub private_key_pem: Option<Zeroizing<String>>,
    /// 仅传递签发阶段、清理状态和固定原因码，禁止写入原始命令和输出。
    pub diagnostics: Arc<Mutex<DomainAcmeLog>>,
}

/// 签发成功后交回证书链和私钥，私钥字符串在释放时清理
pub struct IssuedCertificate {
    pub certificate_pem: String,
    pub private_key_pem: Zeroizing<String>,
    /// 签发机构建议的续签时间，仅可提前本地计划。
    pub suggested_renewal_at: Option<i64>,
}

/// ACME 签发适配边界，并发和到期任务租约由调用方控制。
pub trait Issuer: Send + Sync {
    /// 进程强制指定测试机构时，记录实际使用的机构。
    fn issuer_name<'a>(&self, authority: &'a AcmeAuthority) -> &'a str {
        &authority.issuer
    }

    fn issue(
        &self,
        request: IssueRequest,
    ) -> Pin<Box<dyn Future<Output = Result<IssuedCertificate, IssueError>> + Send + '_>>;
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_token: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_key_secret: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<Zeroizing<String>>,
}

impl Credentials {
    /// 清理复制凭据时常见的 BOM、零宽字符和首尾空白。
    pub fn normalize(&mut self) {
        let fields = [
            &mut self.api_token,
            &mut self.access_key_id,
            &mut self.access_key_secret,
            &mut self.secret_id,
            &mut self.secret_key,
            &mut self.region,
        ];
        for field in fields {
            let Some(value) = field else { continue };
            let cleaned: String = value
                .chars()
                .filter(|character| {
                    !matches!(
                        *character,
                        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
                    )
                })
                .collect();
            value.clear();
            value.push_str(cleaned.trim());
        }
    }

    /// 管理端保存和签发前均只接受选定服务商要求的完整字段，拒绝无关密钥。
    pub fn valid_for(&self, provider: DomainAcmeProvider) -> bool {
        use DomainAcmeProvider::*;
        let fields = [
            &self.api_token,
            &self.access_key_id,
            &self.access_key_secret,
            &self.secret_id,
            &self.secret_key,
        ];
        let count = fields.iter().filter(|field| field.is_some()).count();
        let required = match provider {
            Http01 => count == 0,
            Cloudflare | Digitalocean | Linode | Vultr | Vercel | Netlify | Gandiv5 => {
                count == 1 && self.api_token.is_some()
            }
            Alidns | Route53 | Huaweicloud | Baiducloud | Dnsla | Gname | Godaddyv3 | Porkbun => {
                count == 2 && self.access_key_id.is_some() && self.access_key_secret.is_some()
            }
            Tencentcloud => count == 2 && self.secret_id.is_some() && self.secret_key.is_some(),
        };
        let region = match (provider, &self.region) {
            (Huaweicloud, Some(value)) => {
                (1..=64).contains(&value.len())
                    && !value.starts_with('-')
                    && !value.ends_with('-')
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }
            (Huaweicloud, None) | (_, Some(_)) => false,
            (_, None) => true,
        };
        required
            && region
            && fields.into_iter().flatten().all(|value| {
                (1..=256).contains(&value.len())
                    && value.bytes().all(|byte| byte.is_ascii_graphic())
            })
    }
}
