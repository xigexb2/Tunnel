//! 在磁盘上原子替换已加密的 MQTT 中继配置。

use super::identity::StoredIdentity;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::Path,
};
use uuid::Uuid;

const MAX_STORE: u64 = 32 * 1024 * 1024;

pub(super) type Document = BTreeMap<String, StoredProfile>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredProfile {
    pub(super) owner: String,
    pub(super) label: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) namespace: String,
    pub(super) server_name: String,
    pub(super) enabled: bool,
    pub(super) allow_shared: bool,
    pub(super) ca_pem: Option<String>,
    pub(super) server: StoredCredential,
    pub(super) clients: BTreeMap<String, StoredCredential>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredCredential {
    pub(super) username: String,
    pub(super) sealed_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) tls_identity: Option<StoredIdentity>,
}

pub(super) fn read(path: &Path) -> Result<Document> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Document::new()),
        Err(error) => return Err(error).context("打开 MQTT 中继配置"),
    };
    ensure!(file.metadata()?.is_file(), "MQTT 中继配置必须是普通文件");
    let mut contents = Vec::new();
    file.take(MAX_STORE + 1).read_to_end(&mut contents)?;
    ensure!(
        contents.len() as u64 <= MAX_STORE,
        "MQTT 中继配置文件超过大小上限"
    );
    serde_json::from_slice(&contents).context("解析 MQTT 中继配置")
}

pub(super) fn write(path: &Path, document: &Document) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let contents = serde_json::to_vec(document)?;
        ensure!(
            (contents.len() as u64) < MAX_STORE,
            "MQTT 中继配置文件超过大小上限"
        );
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&contents)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.context("保存 MQTT 中继配置")?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Err(error) = File::open(parent).and_then(|file| file.sync_all())
    {
        tracing::warn!(%error, "同步 MQTT 中继配置目录失败");
    }
    Ok(())
}
