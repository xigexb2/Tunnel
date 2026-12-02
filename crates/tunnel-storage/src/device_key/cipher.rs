//! 使用部署密钥保护客户端 key，密文与设备编号绑定。

use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
};

use tunnel_protocol::device_key::{
    CLIENT_KEY_BYTES, decode_client_key, encode_client_key, valid_legacy_client_key,
};

const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const LEGACY_KEY_SIZE: usize = 43;

pub(crate) fn generate_client_key() -> Result<String> {
    let mut key = [0; CLIENT_KEY_BYTES];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| anyhow!("无法生成客户端 key"))?;
    Ok(encode_client_key(&key))
}

pub struct DeviceKeyCipher(LessSafeKey);

impl DeviceKeyCipher {
    /// 从单独配置的部署密钥派生客户端 key 加密密钥。
    pub fn new(secret: &[u8]) -> Result<Self> {
        ensure!(secret.len() >= 32, "客户端 key 加密密钥至少需要 32 字节");
        let salt = Salt::new(HKDF_SHA256, b"tunnel-device-key-v1");
        let pseudorandom_key = salt.extract(secret);
        let purpose = [b"device key at rest".as_slice()];
        let key = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生客户端 key 加密密钥"))?;
        Ok(Self(LessSafeKey::new(UnboundKey::from(key))))
    }

    pub(crate) fn seal(&self, device: &str, device_key: &str) -> Result<String> {
        let mut nonce = [0; NONCE_SIZE];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow!("无法生成客户端 key 加密随机数"))?;
        let mut ciphertext = decode_client_key(device_key)
            .ok_or_else(|| anyhow!("客户端 key 格式无效"))?
            .to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(device.as_bytes()),
                &mut ciphertext,
            )
            .map_err(|_| anyhow!("客户端 key 加密失败"))?;
        let mut envelope = nonce.to_vec();
        envelope.extend(ciphertext);
        Ok(URL_SAFE_NO_PAD.encode(envelope))
    }

    pub(crate) fn open(&self, device: &str, sealed: &str) -> Result<String> {
        ensure!(sealed.len() <= 96, "客户端 key 密文过长");
        let mut envelope = URL_SAFE_NO_PAD
            .decode(sealed)
            .map_err(|_| anyhow!("客户端 key 密文编码无效"))?;
        ensure!(
            [CLIENT_KEY_BYTES, LEGACY_KEY_SIZE]
                .iter()
                .any(|size| envelope.len() == NONCE_SIZE + size + TAG_SIZE),
            "客户端 key 密文长度无效"
        );
        let (nonce, ciphertext) = envelope.split_at_mut(NONCE_SIZE);
        let nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|_| anyhow!("客户端 key 密文格式无效"))?;
        let key = self
            .0
            .open_in_place(nonce, Aad::from(device.as_bytes()), ciphertext)
            .map_err(|_| anyhow!("客户端 key 解密失败"))?;
        if let Ok(raw) = <&[u8; CLIENT_KEY_BYTES]>::try_from(&*key) {
            return Ok(encode_client_key(raw));
        }
        let legacy = std::str::from_utf8(key)?;
        ensure!(valid_legacy_client_key(legacy), "已有客户端 key 格式无效");
        Ok(legacy.to_owned())
    }
}
