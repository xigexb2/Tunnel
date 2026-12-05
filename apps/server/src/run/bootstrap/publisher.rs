//! 从选中的数据库代次准备可重试的证书和密钥轮换

use super::material::{Materials, Replacement};
use anyhow::{Result, ensure};
use std::{future::Future, pin::Pin};
use tunnel_management::{ManagedMaterialPublisher, ManagedReplacement};
use tunnel_pki as pki;
use tunnel_storage::Database;

pub(super) struct Publisher {
    installation: String,
    database_nonce: String,
    digest: String,
}

impl Publisher {
    pub(super) fn new(installation: String, database_nonce: String, digest: String) -> Self {
        Self {
            installation,
            database_nonce,
            digest,
        }
    }
}

impl ManagedMaterialPublisher for Publisher {
    fn installation_id(&self) -> &str {
        &self.installation
    }

    fn database_nonce(&self) -> &str {
        &self.database_nonce
    }

    fn active_digest(&self) -> &str {
        &self.digest
    }

    fn resume<'a>(
        &'a self,
        db: &'a Database,
        operation: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>>> + Send + 'a>> {
        Box::pin(async move {
            ensure!(
                uuid::Uuid::parse_str(operation).is_ok(),
                "托管轮换操作标识无效"
            );
            db.managed_material_receipt(&self.digest, operation).await
        })
    }

    fn stage<'a>(
        &'a self,
        db: &'a Database,
        operation: &'a str,
        replacement: ManagedReplacement<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(digest) = self.resume(db, operation).await? {
                return Ok(digest);
            }
            let mut material = Materials::load(db, &self.digest).await?;
            let replacement = Replacement::from(replacement);
            // 文件读取和签发链验证在事务外完成，候选确认只占用短写事务
            let payload = tokio::task::spawn_blocking(move || {
                material.replace(replacement)?;
                material.encode()
            })
            .await??;
            let digest = pki::fingerprint(&payload);
            db.stage_managed_material(&self.digest, operation, &digest, &payload)
                .await
        })
    }
}
