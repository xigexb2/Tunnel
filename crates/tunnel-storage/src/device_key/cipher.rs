//! 使用部署密钥保护客户端 key，密文与设备编号绑定。

use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, Salt},
    rand::{SecureRandom, SystemRandom},
};

use tunnel_protocol::device_key::{CLIENT_KEY_BYTES, decode_client_key, encode_client_key};
use zeroize::Zeroizing;

mod acme;
mod compat_clients;
mod ddns;
mod download_proxy;
mod mqtt;
mod totp;

const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const MAX_CLIENT_PRIVATE_KEY: usize = 8 * 1024;
pub(crate) const MAX_DOMAIN_PRIVATE_KEY: usize = 16 * 1024;

/// 生成高熵客户端登记密钥
pub(crate) fn generate_client_key() -> Result<String> {
    let mut key = [0; CLIENT_KEY_BYTES];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| anyhow!("无法生成客户端 key"))?;
    Ok(encode_client_key(&key))
}

/// 分用途持有派生的 AEAD 密钥，封装设备、账号与公网入口的私密材料
pub struct DeviceKeyCipher {
    device: LessSafeKey,
    domain: LessSafeKey,
    domain_acme: LessSafeKey,
    client_certificate: LessSafeKey,
    mqtt_relay: LessSafeKey,
    account_totp: LessSafeKey,
    download_proxy: LessSafeKey,
    compat_clients: LessSafeKey,
}

impl DeviceKeyCipher {
    /// 从单独配置的部署密钥派生客户端 key 加密密钥。
    pub fn new(secret: &[u8]) -> Result<Self> {
        ensure!(secret.len() >= 32, "客户端 key 加密密钥至少需要 32 字节");
        let salt = Salt::new(HKDF_SHA256, b"tunnel-device-key-v1");
        let pseudorandom_key = salt.extract(secret);
        let purpose = [b"device key at rest".as_slice()];
        let device = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生客户端 key 加密密钥"))?;
        let purpose = [b"public domain private key at rest".as_slice()];
        let domain = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生公网证书私钥加密密钥"))?;
        let purpose = [b"public domain ACME credentials at rest v1".as_slice()];
        let domain_acme = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生 DNS 服务商凭据加密密钥"))?;
        let purpose = [b"client certificate private key at rest v1".as_slice()];
        let client_certificate = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生客户端证书私钥加密密钥"))?;
        let purpose = [b"mqtt relay broker credentials at rest v1".as_slice()];
        let mqtt_relay = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生 MQTT 中继凭据加密密钥"))?;
        let purpose = [b"account TOTP seed at rest v1".as_slice()];
        let account_totp = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生动态验证码密钥保护材料"))?;
        let purpose = [b"download proxy credentials at rest v1".as_slice()];
        let download_proxy = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生下载代理凭据加密密钥"))?;
        let purpose = [b"compatibility client settings at rest v1".as_slice()];
        let compat_clients = pseudorandom_key
            .expand(&purpose, &AES_256_GCM)
            .map_err(|_| anyhow!("无法派生兼容客户端配置加密密钥"))?;
        Ok(Self {
            device: LessSafeKey::new(UnboundKey::from(device)),
            domain: LessSafeKey::new(UnboundKey::from(domain)),
            domain_acme: LessSafeKey::new(UnboundKey::from(domain_acme)),
            client_certificate: LessSafeKey::new(UnboundKey::from(client_certificate)),
            mqtt_relay: LessSafeKey::new(UnboundKey::from(mqtt_relay)),
            account_totp: LessSafeKey::new(UnboundKey::from(account_totp)),
            download_proxy: LessSafeKey::new(UnboundKey::from(download_proxy)),
            compat_clients: LessSafeKey::new(UnboundKey::from(compat_clients)),
        })
    }

    /// 加密客户端证书私钥，并将密文上下文绑定到客户端与证书指纹
    pub(super) fn seal_client_certificate(
        &self,
        device: &str,
        fingerprint: &str,
        key: &str,
    ) -> Result<String> {
        ensure!(
            !key.is_empty() && key.len() <= MAX_CLIENT_PRIVATE_KEY,
            "客户端证书私钥长度无效"
        );
        let aad = format!("{device}\0{fingerprint}");
        seal_scoped(&self.client_certificate, aad.as_bytes(), key.as_bytes())
    }

    /// 验证设备和证书绑定后解密私钥，解密结果由清零缓冲区持有
    pub(super) fn open_client_certificate(
        &self,
        device: &str,
        fingerprint: &str,
        sealed: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let aad = format!("{device}\0{fingerprint}");
        open_scoped(
            &self.client_certificate,
            aad.as_bytes(),
            sealed,
            MAX_CLIENT_PRIVATE_KEY,
        )
    }

    pub(crate) fn seal(&self, device: &str, device_key: &str) -> Result<String> {
        let mut nonce = [0; NONCE_SIZE];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow!("无法生成客户端 key 加密随机数"))?;
        let mut ciphertext = decode_client_key(device_key)
            .ok_or_else(|| anyhow!("客户端 key 格式无效"))?
            .to_vec();
        self.device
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
        const SEALED_BYTES: usize = NONCE_SIZE + CLIENT_KEY_BYTES + TAG_SIZE;
        const ENCODED_BYTES: usize = (SEALED_BYTES * 4).div_ceil(3);
        ensure!(sealed.len() == ENCODED_BYTES, "客户端 key 密文长度无效");
        let mut envelope = URL_SAFE_NO_PAD
            .decode(sealed)
            .map_err(|_| anyhow!("客户端 key 密文编码无效"))?;
        ensure!(envelope.len() == SEALED_BYTES, "客户端 key 密文长度无效");
        let (nonce, ciphertext) = envelope.split_at_mut(NONCE_SIZE);
        let nonce = Nonce::try_assume_unique_for_key(nonce)
            .map_err(|_| anyhow!("客户端 key 密文格式无效"))?;
        let key = self
            .device
            .open_in_place(nonce, Aad::from(device.as_bytes()), ciphertext)
            .map_err(|_| anyhow!("客户端 key 解密失败"))?;
        let raw = <&[u8; CLIENT_KEY_BYTES]>::try_from(&*key)?;
        Ok(encode_client_key(raw))
    }

    /// 封装特定公网证书的私钥，绑定账号、域名与指纹
    pub fn seal_domain_key(
        &self,
        owner: &str,
        host: &str,
        fingerprint: &str,
        key: &str,
    ) -> Result<String> {
        ensure!(
            !key.is_empty() && key.len() <= MAX_DOMAIN_PRIVATE_KEY,
            "公网证书私钥长度无效"
        );
        let aad = format!("{owner}\0{host}\0{fingerprint}");
        seal_scoped(&self.domain, aad.as_bytes(), key.as_bytes())
    }

    /// 按账号、域名和指纹认证并解封私钥，绑定不一致时返回错误
    pub fn open_domain_key(
        &self,
        owner: &str,
        host: &str,
        fingerprint: &str,
        sealed: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let aad = format!("{owner}\0{host}\0{fingerprint}");
        open_scoped(&self.domain, aad.as_bytes(), sealed, MAX_DOMAIN_PRIVATE_KEY)
    }
}

fn seal_scoped(key: &LessSafeKey, aad: &[u8], value: &[u8]) -> Result<String> {
    let mut nonce = [0; NONCE_SIZE];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("无法生成凭据加密随机数"))?;
    let mut ciphertext = Zeroizing::new(value.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut *ciphertext,
    )
    .map_err(|_| anyhow!("凭据加密失败"))?;
    let mut envelope = nonce.to_vec();
    envelope.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(envelope))
}

fn open_scoped(
    key: &LessSafeKey,
    aad: &[u8],
    sealed: &str,
    max_plaintext_size: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let max_envelope_size = NONCE_SIZE + max_plaintext_size + TAG_SIZE;
    ensure!(
        sealed.len() <= max_envelope_size.div_ceil(3) * 4,
        "凭据密文过长"
    );
    let mut envelope = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(sealed)
            .map_err(|_| anyhow!("凭据密文编码无效"))?,
    );
    ensure!(
        envelope.len() > NONCE_SIZE + TAG_SIZE && envelope.len() <= max_envelope_size,
        "凭据密文长度无效"
    );
    let (nonce, ciphertext) = envelope.split_at_mut(NONCE_SIZE);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("凭据密文格式无效"))?;
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad), ciphertext)
        .map_err(|_| anyhow!("凭据解密失败"))?;
    Ok(Zeroizing::new(plaintext.to_vec()))
}
