//! 兼容客户端设置的独立密钥用途

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

const MAX_SETTINGS_BYTES: usize = 2 * 1024 * 1024;

impl DeviceKeyCipher {
    /// 管理接口及离线恢复共同使用的兼容入口配置记录
    pub const COMPAT_CLIENT_SETTINGS: (&str, &str) = ("compat_clients", "settings");

    /// 将 FRP 签发材料绑定至 CA 或指定设备及其证书指纹。
    pub fn seal_frp_material(&self, binding: &str, material: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            !material.is_empty() && material.len() <= 160 * 1024,
            "FRP 证书材料长度无效"
        );
        let aad = format!("frp-material-v1\0{binding}");
        Ok(seal_scoped(&self.compat_clients, aad.as_bytes(), material)?.into_bytes())
    }

    /// 读取持久化签发材料时验证所属记录，拒绝跨设备调换密文。
    pub fn open_frp_material(&self, binding: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let aad = format!("frp-material-v1\0{binding}");
        open_scoped(
            &self.compat_clients,
            aad.as_bytes(),
            std::str::from_utf8(sealed)?,
            160 * 1024,
        )
    }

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
