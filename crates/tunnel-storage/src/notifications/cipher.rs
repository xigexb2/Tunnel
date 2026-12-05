//! 通知配置使用部署方提供的密钥加密，密文绑定渠道身份

use super::NotificationChannel;
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeMap, env, fs::File, io::Read, path::Path};
use zeroize::{Zeroize, Zeroizing};

const MAX_KEYS: usize = 8;
const MAX_PLAINTEXT: usize = 8192;
const MAX_KEY_ID: usize = 32;

/// 通知凭据加密与认证的密钥集合，支持按密文代次选择读密钥
pub struct NotificationCipher {
    active: String,
    keys: BTreeMap<String, LessSafeKey>,
    key_fingerprints: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRing {
    active: String,
    keys: BTreeMap<String, String>,
}

impl Drop for KeyRing {
    fn drop(&mut self) {
        self.keys.values_mut().for_each(Zeroize::zeroize);
    }
}

impl NotificationCipher {
    /// 从环境读取通知密钥配置，解析或密钥校验失败时返回错误
    pub fn from_env() -> Result<Option<Self>> {
        env::var_os("TUNNEL_NOTIFICATION_KEYRING_FILE")
            .map(|path| Self::from_keyring(Path::new(&path)))
            .transpose()
    }

    /// 加载单写多读的密钥环。
    pub fn from_keyring(path: &Path) -> Result<Self> {
        Self::from_keyring_snapshot(path).map(|(cipher, _)| cipher)
    }

    /// 返回已解析密钥环与其文件指纹，发布前用同一个指纹绑定精确内容
    pub fn from_keyring_snapshot(path: &Path) -> Result<(Self, String)> {
        let contents = read_key_file(path, 4096)?;
        Self::from_keyring_bytes(contents.as_bytes())
            .map(|cipher| (cipher, tunnel_pki::fingerprint(contents.as_bytes())))
    }

    /// 读取受限长度的内存密钥环，供数据库材料加载与轮换使用
    pub fn from_keyring_bytes(contents: &[u8]) -> Result<Self> {
        ensure!(contents.len() <= 4096, "通知密钥环超出长度上限");
        let ring: KeyRing =
            serde_json::from_slice(contents).map_err(|_| anyhow!("通知密钥环 JSON 无效"))?;
        ensure!(
            (1..=MAX_KEYS).contains(&ring.keys.len()),
            "通知密钥环需要一至八个密钥"
        );
        ensure!(
            ring.keys.contains_key(&ring.active),
            "生效密钥编号不在通知密钥环中"
        );
        let mut keys = BTreeMap::new();
        let mut key_fingerprints = BTreeMap::new();
        for (id, secret) in &ring.keys {
            ensure!(valid_id(id), "通知密钥编号无效");
            let (key, fingerprint) = decode_key(secret)?;
            key_fingerprints.insert(id.clone(), fingerprint);
            keys.insert(id.clone(), key);
        }
        Ok(Self {
            active: ring.active.clone(),
            keys,
            key_fingerprints,
        })
    }

    /// 新写入代次保留现有读密钥。撤旧时写入代次固定，执行器另行核对存量密文
    pub fn check_successor(&self, candidate: &Self) -> Result<bool> {
        let retirement = self.active == candidate.active;
        let (subset, superset) = if retirement {
            (&candidate.key_fingerprints, &self.key_fingerprints)
        } else {
            (&self.key_fingerprints, &candidate.key_fingerprints)
        };
        ensure!(
            subset.len() < superset.len()
                && subset
                    .iter()
                    .all(|(id, fingerprint)| superset.get(id) == Some(fingerprint)),
            "后继密钥环改变了仍在使用的密钥"
        );
        ensure!(
            retirement || !self.keys.contains_key(&candidate.active),
            "后继密钥环须启用新的写入密钥"
        );
        Ok(retirement)
    }

    /// 仅公开配置代次标识，密钥字节始终留在加密边界内
    pub fn active_id(&self) -> &str {
        &self.active
    }

    /// 返回当前可解密的密钥数量
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// 使用当前写密钥认证加密通知敏感字段
    pub fn seal(&self, channel: &NotificationChannel, config: &Value) -> Result<String> {
        let mut raw = serde_json::to_vec(config)?;
        ensure!(raw.len() <= MAX_PLAINTEXT, "通知渠道配置超过 8 KiB");
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow!("无法生成通知加密随机数"))?;
        let mut header = vec![2, self.active.len().try_into()?];
        header.extend(self.active.as_bytes());
        let aad = associated_data(channel, &header);
        self.keys
            .get(&self.active)
            .context("通知生效密钥缺失")?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut raw,
            )
            .map_err(|_| anyhow!("通知渠道配置加密失败"))?;
        let mut envelope = header;
        envelope.extend(nonce);
        envelope.extend(raw);
        Ok(URL_SAFE_NO_PAD.encode(envelope))
    }

    /// 依据密文代次选择密钥并验证完整性，认证失败不返回明文
    pub fn open(&self, channel: &NotificationChannel) -> Result<Value> {
        let mut envelope = decode_envelope(channel)?;
        let (header, id) = envelope_header(&envelope)?;
        let key = self.keys.get(id).context("通知渠道密文引用未配置的密钥")?;
        let (header, data) = envelope.split_at_mut(header);
        let (nonce, ciphertext) = data.split_at_mut(12);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("通知渠道密文格式无效"))?;
        let plain = key
            .open_in_place(
                nonce,
                Aad::from(associated_data(channel, header)),
                ciphertext,
            )
            .map_err(|_| anyhow!("通知渠道配置解密失败"))?;
        serde_json::from_slice(plain).map_err(|_| anyhow!("通知渠道配置无法读取"))
    }

    /// 校验旧行使用的密钥，当前代次的密文也会在迁移时完成真实性校验
    pub(super) fn rewrap(&self, channel: &NotificationChannel) -> Result<Option<String>> {
        let envelope = decode_envelope(channel)?;
        let (_, id) = envelope_header(&envelope)?;
        let config = self.open(channel)?;
        if id == self.active {
            return Ok(None);
        }
        self.seal(channel, &config).map(Some)
    }
}

fn associated_data(channel: &NotificationChannel, header: &[u8]) -> Vec<u8> {
    let mut aad = format!(
        "xigexb-notification-v1\0{}\0{}\0{}",
        channel.owner, channel.id, channel.kind
    )
    .into_bytes();
    aad.push(0);
    aad.extend_from_slice(header);
    aad
}

fn decode_envelope(channel: &NotificationChannel) -> Result<Vec<u8>> {
    ensure!(
        channel.sealed_config.len() <= 12_000,
        "通知密文超过最大长度"
    );
    URL_SAFE_NO_PAD
        .decode(&channel.sealed_config)
        .map_err(|_| anyhow!("通知渠道密文格式无效"))
}

fn envelope_header(envelope: &[u8]) -> Result<(usize, &str)> {
    let [2, length, rest @ ..] = envelope else {
        return Err(anyhow!("不支持的通知渠道密文"));
    };
    let length = usize::from(*length);
    let id = std::str::from_utf8(rest.get(..length).context("通知密文密钥编号不完整")?)?;
    ensure!(valid_id(id), "通知密文密钥编号无效");
    let header = 2 + length;
    ensure!(
        (28..=28 + MAX_PLAINTEXT).contains(&(envelope.len() - header)),
        "通知密文长度不合法"
    );
    Ok((header, id))
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_KEY_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn read_key_file(path: &Path, max: u64) -> Result<Zeroizing<String>> {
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
    let mut contents = Zeroizing::new(String::new());
    file.take(max + 1).read_to_string(&mut contents)?;
    ensure!(contents.len() as u64 <= max, "通知密钥文件过大");
    Ok(contents)
}

fn decode_key(encoded: &str) -> Result<(LessSafeKey, String)> {
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| anyhow!("通知密钥必须使用无填充 Base64 URL 安全编码"))?,
    );
    let key =
        UnboundKey::new(&AES_256_GCM, &raw).map_err(|_| anyhow!("通知密钥解码后须为 32 字节"))?;
    Ok((LessSafeKey::new(key), tunnel_pki::fingerprint(&raw)))
}
