//! 为仍允许接入的过期设备生成可重复交付的恢复包。

use super::*;
use crate::DeviceRotationError;

impl Database {
    /// 管理员确认后为过期设备生成或重新交付同一份未激活恢复包。
    pub async fn recover_client_certificate(
        &self,
        cipher: &DeviceKeyCipher,
        issuer: &Arc<pki::Issuer>,
        owner: &str,
        actor: &str,
        device: Uuid,
    ) -> Result<ClientCertificateBundle, DeviceRotationError> {
        let device = device.to_string();
        let mut tx = self.begin_native_write().await?;
        let now = pki::now();
        let generation = self
            .lock_expired_certificate(&mut tx, owner, &device, now)
            .await?;
        let record = self
            .read_client_certificate(&mut tx, owner, &device, now, true)
            .await?;
        let record = if let Some(record) = record {
            record
        } else {
            // 释放写入事务再签发，重新加锁后校验归属、接入状态和代次。
            drop(tx);
            let certificate = PreparedCertificate::issue(cipher, issuer, &device).await?;
            tx = self.begin_native_write().await?;
            let now = pki::now();
            let current = self
                .lock_expired_certificate(&mut tx, owner, &device, now)
                .await?;
            if generation != current {
                return Err(DeviceRotationError::Conflict(
                    "活动证书代次已变化，请重新验证后操作",
                ));
            }
            match self
                .read_client_certificate(&mut tx, owner, &device, now, true)
                .await?
            {
                Some(record) => record,
                None => {
                    self.store_recovery_bundle(&mut tx, &device, actor, certificate, now)
                        .await?
                }
            }
        };
        let bundle = self
            .finish_certificate_download(
                &mut tx,
                cipher,
                &device,
                actor,
                record,
                "client_certificate_recovery_downloaded",
            )
            .await?;
        tx.commit().await?;
        Ok(bundle)
    }

    async fn store_recovery_bundle(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        actor: &str,
        certificate: PreparedCertificate,
        now: i64,
    ) -> Result<DownloadRecord, DeviceRotationError> {
        self.install_recovery_candidate(
            tx,
            device,
            actor,
            &certificate.public_key_digest,
            &certificate.issued,
            now,
        )
        .await?;
        native_transaction!(tx, connection, {
            // 每个客户端只保留一份可下载的私钥，证书和操作历史仍可供追踪。
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM client_certificate_bundles WHERE client_id=?"),
            ))
            .bind(device)
            .execute(&mut *connection)
            .await?;
            let insert = "INSERT INTO client_certificate_bundles(client_id,fingerprint,sealed_key) VALUES(?,?,?)";
            sqlx::query(sqlx::AssertSqlSafe(self.sql(insert)))
                .bind(device)
                .bind(&certificate.issued.fingerprint)
                .bind(&certificate.sealed_key)
                .execute(connection)
                .await?;
        });
        Ok((
            certificate.issued.fingerprint,
            certificate.sealed_key,
            certificate.issued.chain,
        ))
    }
}
