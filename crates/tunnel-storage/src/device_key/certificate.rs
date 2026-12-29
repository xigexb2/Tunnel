//! 在添加客户端时签发专属证书，以加密方式保留可下载的私钥。

use super::{ClientDetails, DeviceKeyCipher, generate_client_key};
use crate::{
    ClientMqttBinding, Database,
    accounts::ACCESS_AUDIT,
    pki,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Context, Result, ensure};
use sqlx::Row;
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

mod recover;

pub(crate) const CERTIFICATE_BUNDLE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS client_certificate_bundles (
    client_id VARCHAR(36) PRIMARY KEY, fingerprint VARCHAR(64) NOT NULL, sealed_key TEXT NOT NULL,
    FOREIGN KEY(client_id) REFERENCES client_keys(client_id) ON DELETE CASCADE,
    FOREIGN KEY(fingerprint) REFERENCES certificates(fingerprint)
);
"#;

static CERTIFICATE_ISSUE_GATE: Semaphore = Semaphore::const_new(8);

/// 供授权交付的证书链和私钥，私钥缓冲区释放时清零
pub struct ClientCertificateBundle {
    pub chain: String,
    pub key: Zeroizing<Vec<u8>>,
    pub tunnel_ca: String,
}

pub(super) struct PreparedCertificate {
    issued: pki::IssuedDevice,
    public_key_digest: String,
    sealed_key: String,
}

impl PreparedCertificate {
    pub(super) async fn issue(
        cipher: &DeviceKeyCipher,
        issuer: &Arc<pki::Issuer>,
        device: &str,
    ) -> Result<Self> {
        let issuer = Arc::clone(issuer);
        let subject = device.to_owned();
        let permit = CERTIFICATE_ISSUE_GATE.try_acquire()?;
        let (private_key, issued, public_key_digest) = tokio::task::spawn_blocking(move || {
            // 请求取消后签发任务仍会完成，并继续占用并发许可。
            let _permit = permit;
            let (private_key, csr) = pki::make_csr(None)?;
            let private_key = Zeroizing::new(private_key);
            let request = pki::DeviceCsr::parse(&csr)?;
            let digest = request.public_key_digest();
            let issued = issuer.device(&subject, request)?;
            Ok::<_, anyhow::Error>((private_key, issued, digest))
        })
        .await??;
        let sealed_key =
            cipher.seal_client_certificate(device, &issued.fingerprint, &private_key)?;
        Ok(Self {
            issued,
            public_key_digest,
            sealed_key,
        })
    }
}

type DownloadRecord = (String, String, String);

impl Database {
    /// 创建客户端并在同一业务操作中生成首张设备证书
    pub async fn create_client_with_certificate(
        &self,
        cipher: &DeviceKeyCipher,
        issuer: &Arc<pki::Issuer>,
        owner: &str,
        label: &str,
    ) -> Result<(String, String)> {
        self.create_client_with_access(
            cipher,
            issuer,
            owner,
            ClientDetails::from_label(label)?,
            None,
        )
        .await
    }

    /// 创建客户端及首个凭据，可在同一事务绑定 MQTT 接入
    pub async fn create_client_with_access(
        &self,
        cipher: &DeviceKeyCipher,
        issuer: &Arc<pki::Issuer>,
        owner: &str,
        details: ClientDetails<'_>,
        mqtt_access: Option<&ClientMqttBinding>,
    ) -> Result<(String, String)> {
        let device = Uuid::new_v4().to_string();
        let certificate = PreparedCertificate::issue(cipher, issuer, &device).await?;
        let key = generate_client_key()?;
        let sealed_client_key = cipher.seal(&device, &key)?;
        let mut tx = self.begin_native_write().await?;
        self.lock_device_owner(&mut tx, owner).await?;
        self.insert_client(&mut tx, owner, details, &device, &key, &sealed_client_key)
            .await?;
        if let Some(binding) = mqtt_access {
            self.insert_client_mqtt_access(&mut tx, &device, binding)
                .await?;
        }
        self.install_client_certificate(&mut tx, &device, &certificate)
            .await?;
        tx.commit().await?;
        Ok((device, key))
    }

    pub(super) async fn install_client_certificate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        certificate: &PreparedCertificate,
    ) -> Result<()> {
        self.install_initial_device_certificate(
            tx,
            device,
            &certificate.public_key_digest,
            &certificate.issued,
        )
        .await?;
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO client_certificate_bundles(client_id,fingerprint,sealed_key) VALUES(?,?,?)",
            )))
            .bind(device)
            .bind(&certificate.issued.fingerprint)
            .bind(&certificate.sealed_key)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    /// 仅为当前账号可用设备解封下载材料，无匹配证书时返回空值
    pub async fn download_client_certificate(
        &self,
        cipher: &DeviceKeyCipher,
        issuer: &Arc<pki::Issuer>,
        owner: &str,
        actor: &str,
        device: Uuid,
    ) -> Result<Option<ClientCertificateBundle>> {
        let device = device.to_string();
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &device).await?;
        if self.client_type_in(&mut tx, &device).await? != crate::ClientType::Native {
            return Ok(None);
        }
        let mut now = pki::now();
        let mut record = self
            .read_client_certificate(&mut tx, owner, &device, now, false)
            .await?;
        if record.is_none() {
            let Some(previous) = self
                .replaceable_unused_bundle(&mut tx, owner, &device, now)
                .await?
            else {
                return Ok(None);
            };
            // 签发期间释放数据库写入许可，重新加锁后复核是否仍需更换证书。
            drop(tx);
            let certificate = PreparedCertificate::issue(cipher, issuer, &device).await?;
            tx = self.begin_native_write().await?;
            self.lock_device(&mut tx, &device).await?;
            now = pki::now();
            record = self
                .read_client_certificate(&mut tx, owner, &device, now, false)
                .await?;
            if record.is_none()
                && self
                    .replaceable_unused_bundle(&mut tx, owner, &device, now)
                    .await?
                    .as_ref()
                    == Some(&previous)
            {
                record = Some(
                    self.replace_unused_bundle(&mut tx, &device, &previous, certificate)
                        .await?,
                );
            }
        }
        let Some((fingerprint, sealed_key, chain)) = record else {
            return Ok(None);
        };
        let bundle = self
            .finish_certificate_download(
                &mut tx,
                cipher,
                &device,
                actor,
                (fingerprint, sealed_key, chain),
                "client_certificate_downloaded",
            )
            .await?;
        tx.commit().await?;
        Ok(Some(bundle))
    }

    /// 解封 ZIP 私钥并在同一事务记录授权交付，不记录凭据内容。
    async fn finish_certificate_download(
        &self,
        tx: &mut NativeTransaction,
        cipher: &DeviceKeyCipher,
        device: &str,
        actor: &str,
        (fingerprint, sealed_key, chain): DownloadRecord,
        action: &str,
    ) -> Result<ClientCertificateBundle> {
        let key = cipher.open_client_certificate(device, &fingerprint, &sealed_key)?;
        // 签发链由客户端叶证书和 Tunnel CA 组成，根 CA 只留在服务端。
        let (_, issuer) = chain
            .split_once("-----END CERTIFICATE-----")
            .context("客户端证书链缺少 Tunnel CA")?;
        let issuer = issuer.trim_start();
        ensure!(
            pki::certificates(issuer)?.len() == 1,
            "客户端证书链的 Tunnel CA 数量无效"
        );
        let tunnel_ca = issuer.to_owned();
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(ACCESS_AUDIT)))
                .bind(pki::now() * 1000)
                .bind(Uuid::new_v4().to_string())
                .bind(actor)
                .bind(device)
                .bind(action)
                .execute(connection)
                .await?;
        });
        Ok(ClientCertificateBundle {
            chain,
            key,
            tunnel_ca,
        })
    }

    async fn read_client_certificate(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        device: &str,
        now: i64,
        recovery: bool,
    ) -> Result<Option<DownloadRecord>> {
        let record = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT b.fingerprint,b.sealed_key,c.chain FROM client_certificate_bundles b ",
                "JOIN client_owners o ON o.client_id=b.client_id ",
                "JOIN certificates c ON c.fingerprint=b.fingerprint AND c.device=b.client_id ",
                "LEFT JOIN device_identities i ON i.device=b.client_id ",
                "WHERE b.client_id=? AND o.owner=? AND c.expires>? ",
                "AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=b.client_id) ",
                "AND (i.fingerprint=c.fingerprint OR ((i.device IS NULL OR ?=1) AND EXISTS(SELECT 1 FROM device_rotation_operations op ",
                "WHERE op.device=b.client_id AND op.candidate_fingerprint=c.fingerprint ",
                "AND op.expected_generation=COALESCE(i.generation,0) AND op.deadline>? ",
                "AND op.status IN ('verifying','needs_attention'))))",
            ))))
            .bind(device)
            .bind(owner)
            .bind(now)
            .bind(i64::from(recovery))
            .bind(now)
            .fetch_optional(connection)
            .await?
            .map(|row| {
                Ok::<_, sqlx::Error>((
                    row.try_get_unchecked::<String, _>("fingerprint")?,
                    row.try_get_unchecked::<String, _>("sealed_key")?,
                    row.try_get_unchecked::<String, _>("chain")?,
                ))
            })
            .transpose()?
        });
        if let Some((_, _, chain)) = &record {
            pki::pqc_certificates(chain)?;
        }
        Ok(record)
    }

    async fn replaceable_unused_bundle(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        device: &str,
        now: i64,
    ) -> Result<Option<String>> {
        let bundle = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT b.fingerprint FROM client_certificate_bundles b ",
                "JOIN client_owners o ON o.client_id=b.client_id ",
                "JOIN certificates c ON c.fingerprint=b.fingerprint AND c.device=b.client_id ",
                "WHERE b.client_id=? AND o.owner=? AND c.expires<=? ",
                "AND NOT EXISTS(SELECT 1 FROM device_identities i WHERE i.device=b.client_id) ",
                "AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=b.client_id)",
            ))))
            .bind(device)
            .bind(owner)
            .bind(now)
            .fetch_optional(connection)
            .await?
            .map(|row| row.try_get_unchecked::<String, _>(0))
            .transpose()?
        });
        let Some(fingerprint) = bundle else {
            return Ok(None);
        };
        self.ensure_device_usable(tx, device).await?;
        let replaceable = self
            .unused_first_certificate_can_refresh(tx, device, &fingerprint, now)
            .await?;
        Ok(replaceable.then_some(fingerprint))
    }

    /// 首次部署的过期证书可以通过重新下载更换。
    async fn replace_unused_bundle(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        previous: &str,
        certificate: PreparedCertificate,
    ) -> Result<DownloadRecord> {
        self.refresh_unused_device_certificate(
            tx,
            device,
            previous,
            &certificate.public_key_digest,
            &certificate.issued,
        )
        .await?;
        native_transaction!(tx, connection, {
            let changed = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE client_certificate_bundles SET fingerprint=?,sealed_key=? WHERE client_id=? AND fingerprint=?",
            )))
            .bind(&certificate.issued.fingerprint)
            .bind(&certificate.sealed_key)
            .bind(device)
            .bind(previous)
            .execute(connection)
            .await?.rows_affected();
            ensure!(changed == 1, "首次部署证书已变化");
        });
        Ok((
            certificate.issued.fingerprint,
            certificate.sealed_key,
            certificate.issued.chain,
        ))
    }
}
