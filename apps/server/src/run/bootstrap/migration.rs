//! 为已登记的数据卷发布离线签发的后量子 PKI 材料。

use super::ManagedDirectory;
use crate::secret_storage;
use anyhow::{Context, Result};
use std::path::PathBuf;
use tunnel_storage::{maintenance::BootstrapBinding, notifications::NotificationCipher};

pub(crate) async fn publish_migrated_pki(
    data: PathBuf,
    candidate: PathBuf,
    host: String,
    binding: BootstrapBinding,
) -> Result<String> {
    let materials = tokio::task::spawn_blocking(move || {
        let volume = secret_storage::default_path(&data, "managed", false)?;
        let directory = ManagedDirectory::open(volume, Some(&binding.installation_id))?;
        directory.bind_database(&binding.database_nonce, true)?;
        let current = directory.materials(binding.material_digest.as_deref(), None)?;
        directory.migrate_pki(current, &candidate, &host)
    })
    .await??;
    let _ = materials
        .transport_token()
        .await
        .context("核对迁移后的通信口令")?;
    NotificationCipher::from_keyring(&materials.path.join("notification-keys.json"))
        .context("核对迁移后的通知密钥环")?;
    Ok(materials.digest)
}
