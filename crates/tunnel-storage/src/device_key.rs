//! 设备 key 的签发、授权查看与证书接入。

mod cipher;
pub use cipher::DeviceKeyCipher;

use crate::{
    Database, Device,
    accounts::ACCESS_AUDIT,
    pki,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use uuid::Uuid;

pub struct Issued {
    pub chain: String,
    pub expires: i64,
}

macro_rules! issued_row {
    ($driver_row:ty, $text:ident) => {
        impl FromRow<'_, $driver_row> for Issued {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self {
                    chain: row.$text("chain")?,
                    expires: row.try_get("expires")?,
                })
            }
        }
    };
}

issued_row!(SqliteRow, try_get);
issued_row!(PgRow, try_get);
issued_row!(MySqlRow, try_get_unchecked);

impl Database {
    /// 检查与数据库配套的部署密钥是否必须已经存在。
    pub async fn has_device_keys(&self) -> Result<bool> {
        Ok(native_read!(self, pool, {
            sqlx::query("SELECT 1 FROM device_keys LIMIT 1")
                .fetch_optional(pool)
                .await?
                .is_some()
        }))
    }

    /// 设备、归属和永久凭据在同一事务内建立。
    pub async fn create_device(
        &self,
        cipher: &DeviceKeyCipher,
        owner: &str,
        label: &str,
        role: &str,
    ) -> Result<(String, String)> {
        ensure!(
            !label.trim().is_empty() && label.len() <= 120,
            "设备名称无效"
        );
        ensure!(matches!(role, "provider" | "visitor"), "设备角色无效");
        let device = Uuid::new_v4().to_string();
        let key = pki::random_secret();
        let sealed = cipher.seal(&device, &key)?;
        let mut tx = self.begin_native_write().await?;
        self.lock_device_owner(&mut tx, owner).await?;
        native_transaction!(&mut tx, connection, {
            sqlx::query(&self.sql("INSERT INTO devices (id,label,role) VALUES(?,?,?)"))
                .bind(&device)
                .bind(label)
                .bind(role)
                .execute(&mut *connection)
                .await?;
            sqlx::query(&self.sql("INSERT INTO device_owners(device,owner) VALUES(?,?)"))
                .bind(&device)
                .bind(owner)
                .execute(&mut *connection)
                .await?;
            sqlx::query(
                &self.sql("INSERT INTO device_keys(device,digest,sealed_key) VALUES(?,?,?)"),
            )
            .bind(&device)
            .bind(pki::fingerprint(key.as_bytes()))
            .bind(sealed)
            .execute(connection)
            .await?;
        });
        tx.commit().await?;
        Ok((device, key))
    }

    /// 按工作区归属获取设备 key，成功查看前持久化审计。
    pub async fn reveal_device_key(
        &self,
        cipher: &DeviceKeyCipher,
        owner: &str,
        actor: &str,
        device: Uuid,
    ) -> Result<Option<String>> {
        let device = device.to_string();
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &device).await?;
        let sealed: Option<String> = native_transaction!(&mut tx, connection, {
            sqlx::query(&self.sql(concat!(
                "SELECT k.sealed_key FROM device_keys k JOIN device_owners o ON o.device=k.device ",
                "WHERE k.device=? AND o.owner=?",
            )))
            .bind(&device)
            .bind(owner)
            .fetch_optional(connection)
            .await?
            .map(|row| row.try_get_unchecked(0))
            .transpose()?
        });
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let key = cipher.open(&device, &sealed)?;
        native_transaction!(&mut tx, connection, {
            sqlx::query(&self.sql(ACCESS_AUDIT))
                .bind(pki::now() * 1000)
                .bind(Uuid::new_v4().to_string())
                .bind(actor)
                .bind(&device)
                .bind("device_key_revealed")
                .execute(connection)
                .await?;
        });
        tx.commit().await?;
        Ok(Some(key))
    }

    /// 正式数据入口仅接受当前活动证书。
    pub async fn authorized_device(&self, fingerprint: &str) -> Result<Option<(Device, i64)>> {
        certificate_device(self, fingerprint, false).await
    }
}

pub async fn authorize(db: &Database, fingerprint: &str) -> Result<(Device, i64)> {
    db.authorized_device(fingerprint)
        .await?
        .ok_or_else(|| sqlx::Error::RowNotFound.into())
}

/// 控制入口允许候选证书完成持钥确认。
pub async fn authorize_control(db: &Database, fingerprint: &str) -> Result<(Device, i64)> {
    certificate_device(db, fingerprint, true)
        .await?
        .ok_or_else(|| sqlx::Error::RowNotFound.into())
}

async fn certificate_device(
    db: &Database,
    fingerprint: &str,
    allow_candidate: bool,
) -> Result<Option<(Device, i64)>> {
    let statement = db.sql(concat!(
        "SELECT d.id,d.label,d.role,d.rotate,c.expires FROM devices d JOIN certificates c ON c.device=d.id ",
        "LEFT JOIN device_identities i ON i.device=d.id WHERE c.fingerprint=? AND c.expires>? ",
        "AND (i.fingerprint=c.fingerprint OR (?=1 AND EXISTS(SELECT 1 FROM device_rotation_operations o ",
        "WHERE o.device=d.id AND o.candidate_fingerprint=c.fingerprint AND o.expected_generation=COALESCE(i.generation,0) ",
        "AND o.status IN ('verifying','needs_attention') AND (o.source<>'device_key' OR o.deadline>?)))) ",
        "AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=d.id) ",
        "AND NOT EXISTS(SELECT 1 FROM device_access_state s WHERE s.device=d.id AND s.enabled=0) ",
        "AND NOT EXISTS(SELECT 1 FROM device_owners o JOIN accounts a ON a.username=o.owner ",
        "LEFT JOIN account_access_state s ON s.owner=a.username WHERE o.device=d.id AND (a.role='viewer' OR s.enabled=0))",
    ));
    let now = pki::now();
    native_read!(db, pool, {
        let row = sqlx::query(&statement)
            .bind(fingerprint)
            .bind(now)
            .bind(i64::from(allow_candidate))
            .bind(now)
            .fetch_optional(pool)
            .await?;
        row.map(|row| Ok((Device::from_row(&row)?, row.try_get("expires")?)))
            .transpose()
    })
}
