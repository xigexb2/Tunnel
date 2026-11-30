//! 在服务账号的托管卷内生成新写入密钥，保留原密钥供迁移读取。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};
use tunnel_pki as pki;
use tunnel_storage::notifications::NotificationCipher;
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Keyring {
    active: String,
    keys: BTreeMap<String, String>,
    legacy: Option<String>,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        for value in self.keys.values_mut() {
            value.zeroize();
        }
    }
}

pub(super) fn generate(current: &Path, candidate: &Path, generation: &str) -> Result<()> {
    let contents = super::read_regular(current, 4096)?;
    let previous = NotificationCipher::from_keyring(current)?;
    let mut ring: Keyring = serde_json::from_slice(&contents)?;
    ensure!(ring.keys.len() < 8, "包装密钥环需先迁移并撤下旧读密钥");
    ensure!(!ring.keys.contains_key(generation), "新包装密钥代次已存在");
    ring.keys
        .insert(generation.to_owned(), pki::random_secret());
    ring.active = generation.to_owned();
    let payload = Zeroizing::new(serde_json::to_vec(&ring)?);
    pki::write_new(candidate, &payload)?;
    let next = NotificationCipher::from_keyring(candidate)?;
    ensure!(
        !previous.check_successor(&next)?,
        "新包装密钥必须保留已有读密钥"
    );
    Ok(())
}
