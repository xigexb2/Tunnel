//! 使用独立派生密钥加密下载代理凭据，并将密文绑定到代理编号。

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use anyhow::{Result, ensure};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_PASSWORD_BYTES: usize = 255;

impl DeviceKeyCipher {
    /// 保护下载代理密码，生成可持久化的认证密文。
    pub fn seal_download_proxy_password(&self, id: Uuid, password: &str) -> Result<String> {
        ensure!(
            (1..=MAX_PASSWORD_BYTES).contains(&password.len()),
            "代理密码长度无效"
        );
        seal_scoped(&self.download_proxy, id.as_bytes(), password.as_bytes())
    }

    /// 核验代理编号并解密，明文由释放时清零的缓冲区持有。
    pub fn open_download_proxy_password(
        &self,
        id: Uuid,
        sealed: &str,
    ) -> Result<Zeroizing<String>> {
        let bytes = open_scoped(
            &self.download_proxy,
            id.as_bytes(),
            sealed,
            MAX_PASSWORD_BYTES,
        )?;
        Ok(Zeroizing::new(std::str::from_utf8(&bytes)?.to_owned()))
    }
}
