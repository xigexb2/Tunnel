//! 通知配置使用部署方提供的密钥加密，密文绑定渠道身份

use super::NotificationChannel;
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::Value;
use std::{env, fs::File, io::Read};

pub struct NotificationCipher(LessSafeKey);

impl NotificationCipher {
    pub fn from_env() -> Result<Option<Self>> {
        let Some(path) = env::var_os("XIGEXB_NOTIFICATION_KEY_FILE") else {
            return Ok(None);
        };
        let file = File::open(path).context("无法读取通知加密密钥文件")?;
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "通知密钥路径必须指向普通文件");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "通知密钥文件不能允许组或其他用户访问"
            );
        }
        let mut encoded = String::new();
        file.take(129).read_to_string(&mut encoded)?;
        ensure!(encoded.len() <= 128, "通知密钥文件过大");
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| anyhow!("通知密钥必须使用无填充 Base64 URL 安全编码"))?;
        let key = UnboundKey::new(&AES_256_GCM, &raw)
            .map_err(|_| anyhow!("通知密钥解码后须为 32 字节"))?;
        Ok(Some(Self(LessSafeKey::new(key))))
    }

    pub fn seal(&self, channel: &NotificationChannel, config: &Value) -> Result<String> {
        let mut raw = serde_json::to_vec(config)?;
        ensure!(raw.len() <= 8192, "通知渠道配置超过 8 KiB");
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow!("无法生成通知加密随机数"))?;
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context(channel)),
                &mut raw,
            )
            .map_err(|_| anyhow!("通知渠道配置加密失败"))?;
        let mut envelope = Vec::with_capacity(1 + nonce.len() + raw.len());
        envelope.push(1);
        envelope.extend(nonce);
        envelope.extend(raw);
        Ok(URL_SAFE_NO_PAD.encode(envelope))
    }

    pub fn open(&self, channel: &NotificationChannel) -> Result<Value> {
        let mut envelope = URL_SAFE_NO_PAD
            .decode(&channel.sealed_config)
            .map_err(|_| anyhow!("通知渠道密文格式无效"))?;
        ensure!(
            envelope.len() >= 29 && envelope.len() <= 8221 && envelope[0] == 1,
            "不支持的通知渠道密文"
        );
        let (_, data) = envelope.split_at_mut(1);
        let (nonce, ciphertext) = data.split_at_mut(12);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("通知渠道密文格式无效"))?;
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(context(channel)), ciphertext)
            .map_err(|_| anyhow!("通知渠道配置解密失败"))?;
        serde_json::from_slice(plain).map_err(|_| anyhow!("通知渠道配置无法读取"))
    }
}

fn context(channel: &NotificationChannel) -> String {
    format!(
        "xigexb-notification-v1\0{}\0{}\0{}",
        channel.owner, channel.id, channel.kind
    )
}
