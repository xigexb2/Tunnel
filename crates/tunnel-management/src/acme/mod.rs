//! 管理公网域名的 ACME DNS-01 签发和续签。

use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin};
use tunnel_storage::{DomainAcmeFailure, DomainAcmeProvider};
use zeroize::Zeroizing;

mod api;
mod worker;
pub(super) use api::router;
pub use worker::run;

#[derive(Clone, Copy, Default)]
pub struct Availability(pub bool);

pub type IssueError = DomainAcmeFailure;

/// 后台签发任务交付给 DNS 提供方的数据，任务持有凭据直到签发请求处理完毕
pub struct IssueRequest {
    pub host: String,
    pub email: String,
    pub provider: DomainAcmeProvider,
    pub credentials: Credentials,
}

/// 签发成功后交回证书链和私钥，私钥字符串在释放时清理
pub struct IssuedCertificate {
    pub certificate_pem: String,
    pub private_key_pem: Zeroizing<String>,
}

/// DNS-01 签发适配边界，并发和到期任务租约由调用方控制
pub trait Issuer: Send + Sync {
    fn issue(
        &self,
        request: IssueRequest,
    ) -> Pin<Box<dyn Future<Output = Result<IssuedCertificate, IssueError>> + Send + '_>>;
}

#[derive(Deserialize, Serialize)]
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
}

impl Credentials {
    fn valid_for(&self, provider: DomainAcmeProvider) -> bool {
        let present = |value: &Option<Zeroizing<String>>| value.is_some();
        let token = present(&self.api_token);
        let access = present(&self.access_key_id) || present(&self.access_key_secret);
        let secret = present(&self.secret_id) || present(&self.secret_key);
        let required = match provider {
            DomainAcmeProvider::Cloudflare => token && !access && !secret,
            DomainAcmeProvider::Alidns | DomainAcmeProvider::Route53 => {
                !token
                    && present(&self.access_key_id)
                    && present(&self.access_key_secret)
                    && !secret
            }
            DomainAcmeProvider::Tencentcloud => {
                !token && !access && present(&self.secret_id) && present(&self.secret_key)
            }
        };
        required
            && [
                &self.api_token,
                &self.access_key_id,
                &self.access_key_secret,
                &self.secret_id,
                &self.secret_key,
            ]
            .into_iter()
            .filter_map(Option::as_ref)
            .all(|value| {
                (1..=256).contains(&value.len())
                    && value.bytes().all(|byte| byte.is_ascii_graphic())
            })
    }
}
