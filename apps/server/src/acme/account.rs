//! ACME 账户缓存、代理读取和续期建议处理。

use super::{RustAcme, files::write_private_file, http_client::AcmeHttpClient};
use anyhow::Result;
use base64::Engine;
use instant_acme::{
    Account, AccountCredentials, CertificateIdentifier, ExternalAccountKey, NewAccount,
};
use sha2::Digest;
use std::io::BufReader;
use tokio::fs;
use tunnel_management::acme::IssueError;

impl RustAcme {
    pub(super) async fn ari_suggested_at(
        &self,
        account: &Account,
        certificate_pem: &str,
    ) -> Option<i64> {
        let mut reader = BufReader::new(certificate_pem.as_bytes());
        let certificate = rustls_pemfile::certs(&mut reader).next()?.ok()?;
        let identifier = CertificateIdentifier::try_from(&certificate).ok()?;
        let (info, _) = account.renewal_info(&identifier).await.ok()?;
        let start = info.suggested_window.start.unix_timestamp();
        let end = info.suggested_window.end.unix_timestamp();
        (end > start).then(|| start.saturating_add((end - start) / 2))
    }

    pub(super) async fn account(
        &self,
        directory: &str,
        email: &str,
        eab: Option<&tunnel_management::acme::AcmeEab>,
        proxy_id: Option<uuid::Uuid>,
    ) -> Result<Account, IssueError> {
        let id = data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(directory.as_bytes()));
        let path = self.state_dir.join(format!("account-{id}.json"));
        let proxy = self.proxy(proxy_id).await?;
        let http = AcmeHttpClient::new(proxy).map_err(|_| IssueError::Unavailable)?;
        let builder = Account::builder_with_http(Box::new(http));
        if let Ok(data) = fs::read(&path).await {
            if let Ok(credentials) = serde_json::from_slice::<AccountCredentials>(&data) {
                if let Ok(account) = builder.from_credentials(credentials).await {
                    return Ok(account);
                }
            }
        }
        let contact = format!("mailto:{email}");
        let contact = [contact.as_str()];
        let external = eab.and_then(|value| {
            let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value.hmac.as_bytes())
                .ok()?;
            Some(ExternalAccountKey::new(value.kid.to_string(), &key))
        });
        let proxy = self.proxy(proxy_id).await?;
        let http = AcmeHttpClient::new(proxy).map_err(|_| IssueError::Unavailable)?;
        let builder = Account::builder_with_http(Box::new(http));
        let (account, credentials) = builder
            .create(
                &NewAccount {
                    contact: &contact,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory.to_owned(),
                external.as_ref(),
            )
            .await
            .map_err(|_| IssueError::Provider)?;
        let data = serde_json::to_vec(&credentials).map_err(|_| IssueError::Unavailable)?;
        write_private_file(&path, &data).await?;
        Ok(account)
    }

    pub(super) async fn proxy(
        &self,
        proxy_id: Option<uuid::Uuid>,
    ) -> Result<Option<tunnel_management::AcmeProxy>, IssueError> {
        let Some(id) = proxy_id else {
            return Ok(None);
        };
        let proxies = self.proxies.read().await;
        let store = proxies.as_ref().ok_or(IssueError::Unavailable)?;
        store
            .acme_proxy(id)
            .await
            .map(Some)
            .map_err(|_| IssueError::Unavailable)
    }
}
