//! 兼容客户端设置的独立密钥用途

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

const MAX_SETTINGS_BYTES: usize = 2 * 1024 * 1024;

impl DeviceKeyCipher {
    /// 加密 FRP 与中微子入口的完整配置快照
    pub fn seal_compat_clients(&self, settings: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            settings.len() <= MAX_SETTINGS_BYTES,
            "兼容客户端设置超过大小上限"
        );
        Ok(seal_scoped(&self.compat_clients, b"compat_clients", settings)?.into_bytes())
    }

    /// 解密兼容客户端配置，明文只在受控缓冲区中存在
    pub fn open_compat_clients(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let encoded = std::str::from_utf8(sealed)?;
        open_scoped(
            &self.compat_clients,
            b"compat_clients",
            encoded,
            MAX_SETTINGS_BYTES,
        )
    }
}
