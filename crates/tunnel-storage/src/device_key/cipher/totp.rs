//! 动态验证码密钥按账号和绑定代次进行认证加密
//!
//! 创建时间：2026-12-05T15:51:47+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use anyhow::{Result, ensure};
use uuid::Uuid;
use zeroize::Zeroizing;

/// 认证器共享密钥的字节数
const TOTP_SEED_BYTES: usize = 20;

impl DeviceKeyCipher {
    /// 封装与指定账号和绑定代次关联的动态验证码密钥
    ///
    /// 密钥长度无效、随机数生成失败或加密失败时返回错误。
    pub fn seal_account_totp(&self, owner: &str, generation: Uuid, seed: &[u8]) -> Result<String> {
        ensure!(seed.len() == TOTP_SEED_BYTES, "动态验证码密钥长度无效");
        let context = format!("{owner}\0{generation}");
        seal_scoped(&self.account_totp, context.as_bytes(), seed)
    }

    /// 核对密文绑定账号和代次，临时解密结果由清零缓冲区持有
    ///
    /// 绑定校验失败、密文格式无效或解密失败时返回错误。
    pub fn open_account_totp(
        &self,
        owner: &str,
        generation: Uuid,
        sealed: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let context = format!("{owner}\0{generation}");
        let seed = open_scoped(
            &self.account_totp,
            context.as_bytes(),
            sealed,
            TOTP_SEED_BYTES,
        )?;
        ensure!(seed.len() == TOTP_SEED_BYTES, "动态验证码密钥长度无效");
        Ok(seed)
    }
}
