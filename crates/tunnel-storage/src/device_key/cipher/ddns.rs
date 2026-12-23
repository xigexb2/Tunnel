//! 使用独立派生密钥保护动态 DNS 服务商凭据。

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

const MAX_DDNS_CREDENTIALS: usize = 8 * 1024;

impl DeviceKeyCipher {
    /// 按账号和凭据编号封装 DDNS 服务商配置，数据库只保存密文。
    pub fn seal_ddns_credentials(
        &self,
        owner: &str,
        credential_id: &str,
        plaintext: &str,
    ) -> Result<String> {
        ensure!(!owner.is_empty() && owner.len() <= 40, "DDNS 凭据账号无效");
        ensure!(
            !credential_id.is_empty()
                && credential_id.len() <= 96
                && credential_id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte)),
            "DDNS 凭据编号无效"
        );
        ensure!(
            !plaintext.is_empty() && plaintext.len() <= MAX_DDNS_CREDENTIALS,
            "DDNS 凭据长度无效"
        );
        let aad = format!("{owner}\0{credential_id}");
        seal_scoped(&self.domain_acme, aad.as_bytes(), plaintext.as_bytes())
    }

    /// 按账号和凭据编号解封 DDNS 配置，明文由清零缓冲区持有。
    pub fn open_ddns_credentials(
        &self,
        owner: &str,
        credential_id: &str,
        sealed: &str,
    ) -> Result<Zeroizing<String>> {
        let aad = format!("{owner}\0{credential_id}");
        let bytes = open_scoped(
            &self.domain_acme,
            aad.as_bytes(),
            sealed,
            MAX_DDNS_CREDENTIALS,
        )?;
        Ok(Zeroizing::new(std::str::from_utf8(&bytes)?.to_owned()))
    }
}
