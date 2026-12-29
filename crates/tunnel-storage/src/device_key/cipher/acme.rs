//! 使用专用派生密钥保护 ACME DNS 服务商凭据。

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use crate::{AcmeAuthority, AcmeOptions, DomainAcmeProvider};
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

const MAX_ACME_CREDENTIALS: usize = 4_096;

impl DeviceKeyCipher {
    /// 使用SSL证书 ID 作为作用域保护独立证书签发凭据。
    pub fn seal_public_certificate_issuance_credentials(
        &self,
        owner: &str,
        certificate_id: &str,
        plaintext: &str,
    ) -> Result<String> {
        let aad = format!("public-certificate-issuance\0{owner}\0{certificate_id}");
        self.seal_issue_secrets(aad.as_bytes(), plaintext)
    }

    /// 使用资源作用域解封 DNS 凭据，仅供签发任务使用。
    pub fn open_public_certificate_issuance_credentials(
        &self,
        owner: &str,
        certificate_id: &str,
        sealed: &str,
    ) -> Result<Zeroizing<String>> {
        let aad = format!("public-certificate-issuance\0{owner}\0{certificate_id}");
        self.open_issue_secrets(aad.as_bytes(), sealed)
    }

    pub fn seal_domain_acme_credentials(
        &self,
        owner: &str,
        host: &str,
        provider: DomainAcmeProvider,
        credentials: &str,
    ) -> Result<String> {
        ensure!(
            provider != DomainAcmeProvider::Http01,
            "HTTP-01 无需 DNS 凭据"
        );
        ensure!(
            !credentials.is_empty() && credentials.len() <= MAX_ACME_CREDENTIALS,
            "DNS 服务商凭据长度无效"
        );
        let aad = format!("{owner}\0{host}\0{}", provider.as_str());
        seal_scoped(&self.domain_acme, aad.as_bytes(), credentials.as_bytes())
    }

    pub fn open_domain_acme_credentials(
        &self,
        owner: &str,
        host: &str,
        provider: DomainAcmeProvider,
        sealed: &str,
    ) -> Result<Zeroizing<String>> {
        ensure!(
            provider != DomainAcmeProvider::Http01,
            "HTTP-01 无需 DNS 凭据"
        );
        let aad = format!("{owner}\0{host}\0{}", provider.as_str());
        let credentials = open_scoped(
            &self.domain_acme,
            aad.as_bytes(),
            sealed,
            MAX_ACME_CREDENTIALS,
        )?;
        Ok(Zeroizing::new(
            std::str::from_utf8(&credentials)?.to_owned(),
        ))
    }
}

const MAX_ISSUE_SECRETS: usize = 32 * 1024;

/// 使用独立用途和结构化 AAD，隔离全局 EAB、域名密钥和 DNS 凭据。
fn issue_context(
    scope: Option<(&str, &str)>,
    authority: Option<&AcmeAuthority>,
) -> Result<Vec<u8>> {
    let directory = authority.map(|value| (&value.issuer, &value.directory_url));
    Ok(serde_json::to_vec(&("acme-issuance", scope, directory))?)
}

impl DeviceKeyCipher {
    pub fn seal_domain_acme_secrets(
        &self,
        owner: &str,
        host: &str,
        options: &AcmeOptions,
        plaintext: &str,
    ) -> Result<String> {
        let aad = issue_context(Some((owner, host)), options.authority.as_ref())?;
        self.seal_issue_secrets(&aad, plaintext)
    }

    pub fn open_domain_acme_secrets(
        &self,
        owner: &str,
        host: &str,
        options: &AcmeOptions,
        sealed: &str,
    ) -> Result<Zeroizing<String>> {
        let aad = issue_context(Some((owner, host)), options.authority.as_ref())?;
        self.open_issue_secrets(&aad, sealed)
    }

    pub fn seal_acme_global_secrets(
        &self,
        authority: &AcmeAuthority,
        plaintext: &str,
    ) -> Result<String> {
        let aad = issue_context(None, Some(authority))?;
        self.seal_issue_secrets(&aad, plaintext)
    }

    pub fn open_acme_global_secrets(
        &self,
        authority: &AcmeAuthority,
        sealed: &str,
    ) -> Result<Zeroizing<String>> {
        let aad = issue_context(None, Some(authority))?;
        self.open_issue_secrets(&aad, sealed)
    }

    fn seal_issue_secrets(&self, aad: &[u8], plaintext: &str) -> Result<String> {
        ensure!(
            !plaintext.is_empty() && plaintext.len() <= MAX_ISSUE_SECRETS,
            "签发凭据长度无效"
        );
        seal_scoped(&self.domain_acme, aad, plaintext.as_bytes())
    }

    fn open_issue_secrets(&self, aad: &[u8], sealed: &str) -> Result<Zeroizing<String>> {
        let contents = open_scoped(&self.domain_acme, aad, sealed, MAX_ISSUE_SECRETS)?;
        Ok(Zeroizing::new(std::str::from_utf8(&contents)?.to_owned()))
    }
}
