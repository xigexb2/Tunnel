//! 将已授权的 MQTT 证书候选和加密下载私钥一并提交。

use super::*;
use crate::{Issued, device_rotation::DeviceRotation};

impl Database {
    pub(super) async fn install_mqtt_pqc_migration_bundle(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        operation: &DeviceRotation,
        prepared: PreparedCertificate,
    ) -> Result<DownloadRecord> {
        let PreparedCertificate {
            issued,
            public_key_digest,
            sealed_key,
        } = prepared;
        let fingerprint = issued.fingerprint;
        let issued = Issued {
            chain: issued.chain,
            expires: issued.expires_at,
        };
        self.store_pqc_migration_candidate(
            tx,
            operation,
            device,
            &fingerprint,
            &public_key_digest,
            &issued,
        )
        .await?;
        native_transaction!(tx, connection, {
            let changed = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE client_certificate_bundles SET fingerprint=?,sealed_key=? WHERE client_id=?",
            )))
            .bind(&fingerprint).bind(&sealed_key).bind(device).execute(&mut *connection).await?.rows_affected();
            if changed == 0 {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO client_certificate_bundles(client_id,fingerprint,sealed_key) VALUES(?,?,?)",
                )))
                .bind(device).bind(&fingerprint).bind(&sealed_key).execute(connection).await?;
            }
        });
        Ok((fingerprint, sealed_key, issued.chain))
    }
}
