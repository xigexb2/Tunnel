//! 通知包装密钥轮换保留现有密文引用的读密钥

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tunnel_pki as pki;
use tunnel_storage::notifications::NotificationCipher;
use zeroize::{Zeroize, Zeroizing};

pub(super) const MAX_BYTES: u64 = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Keyring {
    active: String,
    keys: BTreeMap<String, String>,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        self.keys.values_mut().for_each(Zeroize::zeroize);
    }
}

pub(super) fn initial() -> Result<Zeroizing<String>> {
    let keyring = Keyring {
        active: "initial".into(),
        keys: BTreeMap::from([("initial".into(), pki::random_secret())]),
    };
    Ok(Zeroizing::new(serde_json::to_string(&keyring)?))
}

pub(super) fn generate(current: &str, generation: &str) -> Result<Zeroizing<String>> {
    let previous = NotificationCipher::from_keyring_bytes(current.as_bytes())?;
    let mut ring: Keyring =
        serde_json::from_str(current).map_err(|_| anyhow!("通知密钥环 JSON 无效"))?;
    ensure!(ring.keys.len() < 8, "请重新包装通知凭据并撤下闲置读密钥");
    ensure!(!ring.keys.contains_key(generation), "新包装密钥代次已存在");
    ring.keys
        .insert(generation.to_owned(), pki::random_secret());
    ring.active = generation.to_owned();
    let payload = Zeroizing::new(serde_json::to_string(&ring)?);
    let next = NotificationCipher::from_keyring_bytes(payload.as_bytes())?;
    ensure!(
        !previous.check_successor(&next)?,
        "新包装密钥必须保留已有读密钥"
    );
    Ok(payload)
}
