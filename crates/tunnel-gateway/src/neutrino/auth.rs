//! 中微子控制连接的 license 认证与 Tunnel 提供端归属验证。
//!
//! 创建时间：2026-12-11T21:03:55+0800
//! 版本：0.0.1
//! 作者：xigexb

use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::Arc,
};
use tunnel_storage::Database;

/// 客户端在首个 AUTH 帧中发送的 license 和客户端标识。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeutrinoAuth {
    pub license_key: String,
    pub client_id: String,
}

impl NeutrinoAuth {
    /// 读取 `license_key,client_id`，也支持仅发送 license 的客户端。
    ///
    /// # Errors
    ///
    /// license 为空或分隔符多于一个时返回错误。
    pub fn parse(info: &str) -> Result<Self> {
        let (license_key, client_id) = info.split_once(',').unwrap_or((info, ""));
        let license_key = license_key.trim();
        ensure!(!license_key.is_empty(), "中微子 license 为空");
        ensure!(!client_id.contains(','), "中微子认证帧格式无效");
        Ok(Self {
            license_key: license_key.to_owned(),
            client_id: client_id.trim().to_owned(),
        })
    }
}

/// 已认证的中微子控制连接及其 Tunnel 设备与账号。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeutrinoIdentity {
    pub license_key: String,
    pub client_id: String,
    pub provider_id: String,
    pub owner: String,
}

/// 首帧凭据匹配与提供端归属查询的异步结果。
pub type AuthFuture = Pin<Box<dyn Future<Output = Result<NeutrinoIdentity>> + Send>>;

/// 为控制连接验证凭据，供后续业务层登记和撤销会话。
pub trait Authenticator: Send + Sync {
    /// 匹配客户端凭据并返回关联的 Tunnel 提供端与账号。
    fn authenticate(&self, auth: NeutrinoAuth) -> AuthFuture;
}

/// 使用当前网关代次的凭据和数据库中的设备归属认证控制连接。
#[derive(Clone)]
pub struct StaticAuthenticator {
    credentials: Arc<NeutrinoCredentials>,
    db: Arc<Database>,
}

/// 已校验并按 license 组织的中微子凭据。
pub struct NeutrinoCredentials(HashMap<String, LicenseBinding>);

struct LicenseBinding {
    provider_id: String,
    client_ids: HashSet<String>,
}

impl NeutrinoCredentials {
    /// 按 license、客户端标识和提供端标识的顺序读取凭据记录。
    ///
    /// 客户端标识为空时仅匹配 license，允许客户端首次启动生成标识。
    ///
    /// # Errors
    ///
    /// 缺少记录、license 或提供端，或者同一 license 关联多个提供端时返回错误。
    pub fn from_records<'a>(
        records: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
    ) -> Result<Self> {
        let mut licenses = HashMap::new();
        for (index, (license_key, client_id, provider_id)) in records.into_iter().enumerate() {
            ensure!(
                !license_key.is_empty() && !provider_id.is_empty(),
                "中微子凭据第 {} 项缺少 license 或提供端",
                index + 1
            );
            let binding =
                licenses
                    .entry(license_key.to_owned())
                    .or_insert_with(|| LicenseBinding {
                        provider_id: provider_id.to_owned(),
                        client_ids: HashSet::new(),
                    });
            ensure!(
                binding.provider_id == provider_id,
                "中微子凭据第 {} 项的 license 已关联其他提供端",
                index + 1
            );
            binding.client_ids.insert(client_id.to_owned());
        }
        ensure!(!licenses.is_empty(), "中微子凭据为空");
        Ok(Self(licenses))
    }
}

impl StaticAuthenticator {
    /// 使用已校验的凭据和数据库中的提供端归属构造认证器。
    pub fn new(credentials: NeutrinoCredentials, db: Arc<Database>) -> Self {
        Self {
            credentials: Arc::new(credentials),
            db,
        }
    }
}

impl Authenticator for StaticAuthenticator {
    /// 校验 license 与客户端标识，查询关联设备的当前账号。
    fn authenticate(&self, auth: NeutrinoAuth) -> AuthFuture {
        let provider_id = self
            .credentials
            .0
            .get(&auth.license_key)
            .filter(|binding| {
                binding.client_ids.contains("") || binding.client_ids.contains(&auth.client_id)
            })
            .map(|binding| binding.provider_id.clone());
        let db = self.db.clone();
        Box::pin(async move {
            let provider_id = provider_id.context("中微子凭据无效")?;
            let owner = db
                .device_owner(&provider_id)
                .await?
                .context("中微子提供端未关联账号")?;
            Ok(NeutrinoIdentity {
                license_key: auth.license_key,
                client_id: auth.client_id,
                provider_id,
                owner,
            })
        })
    }
}

impl<F, Fut> Authenticator for F
where
    F: Fn(NeutrinoAuth) -> Fut + Send + Sync,
    Fut: Future<Output = Result<NeutrinoIdentity>> + Send + 'static,
{
    /// 将异步认证函数适配为控制连接认证器。
    fn authenticate(&self, auth: NeutrinoAuth) -> AuthFuture {
        Box::pin(self(auth))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AUTH 解析会拒绝空 license 并保留客户端标识。
    #[tokio::test]
    async fn auth_requires_license() {
        assert!(NeutrinoAuth::parse(",client").is_err());
        assert_eq!(
            NeutrinoAuth::parse("license,client").unwrap().client_id,
            "client"
        );
    }
}
