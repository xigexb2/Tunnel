//! 设备 key 的签发、授权查看与证书接入。

mod certificate;
mod cipher;
pub(crate) mod client_type;
mod details;
mod edit;
pub(crate) mod mqtt_access;
pub(crate) use certificate::CERTIFICATE_BUNDLE_SCHEMA;
pub use certificate::ClientCertificateBundle;
pub use cipher::DeviceKeyCipher;
pub(crate) use cipher::generate_client_key;
pub use details::{ClientDetails, ClientPatch, ClientUpdate};
pub use edit::ClientKeyUpdate;

use crate::{
    Client, Database,
    accounts::{ACCESS_AUDIT, access::admitted_device},
    pki,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::Result;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use uuid::Uuid;

/// 设备证书签发结果，携带证书链和到期时间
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
    pub async fn has_client_keys(&self) -> Result<bool> {
        Ok(native_read!(self, pool, {
            sqlx::query("SELECT 1 FROM client_keys LIMIT 1")
                .fetch_optional(pool)
                .await?
                .is_some()
        }))
    }

    /// 设备、归属和永久凭据在同一事务内建立。
    pub async fn create_client(
        &self,
        cipher: &DeviceKeyCipher,
        owner: &str,
        label: &str,
    ) -> Result<(String, String)> {
        self.create_keyed_client(
            cipher,
            owner,
            ClientDetails::from_label(label)?,
            crate::ClientType::Native,
        )
        .await
    }

    /// 创建独立协议的设备与密钥，类型标记和归属一并提交。
    pub async fn create_keyed_client(
        &self,
        cipher: &DeviceKeyCipher,
        owner: &str,
        details: ClientDetails<'_>,
        kind: crate::ClientType,
    ) -> Result<(String, String)> {
        let device = Uuid::new_v4().to_string();
        let key = generate_client_key()?;
        let sealed = cipher.seal(&device, &key)?;
        let mut tx = self.begin_native_write().await?;
        self.lock_device_owner(&mut tx, owner).await?;
        self.insert_client(&mut tx, owner, details, &device, &key, &sealed)
            .await?;
        if kind != crate::ClientType::Native {
            self.set_runtime_value_in(&mut tx, client_type::NAMESPACE, &device, kind.bytes())
                .await?;
        }
        tx.commit().await?;
        Ok((device, key))
    }

    async fn insert_client(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        details: ClientDetails<'_>,
        device: &str,
        key: &str,
        sealed: &str,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO clients (id,label,note,apply_global_security_group) VALUES(?,?,?,?)",
            )))
            .bind(device)
            .bind(details.label)
            .bind(details.note)
            .bind(i64::from(details.apply_global_security_group))
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("INSERT INTO client_owners(client_id,owner) VALUES(?,?)"),
            ))
            .bind(device)
            .bind(owner)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO client_keys(client_id,digest,sealed_key) VALUES(?,?,?)",
            )))
            .bind(device)
            .bind(pki::fingerprint(key.as_bytes()))
            .bind(sealed)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    /// 按账号归属获取设备密钥，返回密钥前持久化审计记录。
    pub async fn reveal_client_key(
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
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT k.sealed_key FROM client_keys k JOIN client_owners o ON o.client_id=k.client_id ",
                "WHERE k.client_id=? AND o.owner=?",
            ))))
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
            sqlx::query(sqlx::AssertSqlSafe(self.sql(ACCESS_AUDIT)))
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
    pub async fn authorized_client(&self, fingerprint: &str) -> Result<Option<(Client, i64)>> {
        certificate_device(self, fingerprint, false).await
    }
}

/// 根据证书指纹查找并验证当前可准入的客户端身份
pub async fn authorize(db: &Database, fingerprint: &str) -> Result<(Client, i64)> {
    db.authorized_client(fingerprint)
        .await?
        .ok_or_else(|| sqlx::Error::RowNotFound.into())
}

/// 控制入口允许候选证书完成持钥确认。
pub async fn authorize_control(db: &Database, fingerprint: &str) -> Result<(Client, i64)> {
    certificate_device(db, fingerprint, true)
        .await?
        .ok_or_else(|| sqlx::Error::RowNotFound.into())
}

async fn certificate_device(
    db: &Database,
    fingerprint: &str,
    allow_candidate: bool,
) -> Result<Option<(Client, i64)>> {
    // 轮换状态由设备目录单独读取。
    let query = format!(
        "SELECT d.id,d.label,d.note,d.apply_global_security_group,t.state_value AS client_type,NULL AS rotate,c.expires,
         COALESCE(m.profile_id,'') AS mqtt_profile,COALESCE(m.authentication,'') AS mqtt_authentication
         FROM clients d {} JOIN certificates c ON c.device=d.id
         LEFT JOIN device_identities i ON i.device=d.id LEFT JOIN client_mqtt_access m ON m.client_id=d.id
         WHERE (t.state_value IS NULL OR t.state_value=?) AND c.fingerprint=? AND c.expires>?
         AND (i.fingerprint=c.fingerprint OR (?=1 AND EXISTS(SELECT 1 FROM device_rotation_operations o
         WHERE o.device=d.id AND o.candidate_fingerprint=c.fingerprint AND o.expected_generation=COALESCE(i.generation,0)
         AND o.status IN ('verifying','needs_attention')
         AND ((o.source='device_key' AND i.generation IS NULL AND o.deadline>?)
         OR (o.source<>'device_key' AND i.generation IS NOT NULL))))) AND {}",
        db.client_type_join(),
        admitted_device!("d.id"),
    );
    let statement = db.adapt_sql(&query);
    let now = pki::now();
    native_read!(db, pool, {
        let row = sqlx::query(sqlx::AssertSqlSafe(&*statement))
            .bind(client_type::NAMESPACE.as_bytes())
            .bind(crate::ClientType::Native.bytes())
            .bind(fingerprint)
            .bind(now)
            .bind(i64::from(allow_candidate))
            .bind(now)
            .fetch_optional(pool)
            .await?;
        row.map(|row| Ok((Client::from_row(&row)?, row.try_get("expires")?)))
            .transpose()
    })
}
