//! 使用专用派生密钥保护 ACME DNS 服务商凭据。

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use crate::DomainAcmeProvider;
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

const MAX_ACME_CREDENTIALS: usize = 4_096;

impl DeviceKeyCipher {
    pub fn seal_domain_acme_credentials(
        &self,
        owner: &str,
        host: &str,
        provider: DomainAcmeProvider,
        credentials: &str,
    ) -> Result<String> {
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
