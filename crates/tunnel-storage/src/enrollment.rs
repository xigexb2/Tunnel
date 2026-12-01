//! 设备邀请、证书签发和凭据授权

use crate::{
    Database, Device,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::sync::Arc;
use tunnel_pki as pki;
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

pub async fn invite(
    db: &Database,
    owner: &str,
    label: &str,
    role: &str,
) -> Result<(String, String)> {
    ensure!(
        !label.trim().is_empty() && label.len() <= 120,
        "设备名称无效"
    );
    ensure!(matches!(role, "provider" | "visitor"), "设备角色无效");
    let id = Uuid::new_v4().to_string();
    let token = pki::random_secret();
    let mut tx = db.begin_native_write().await?;
    db.lock_device_owner(&mut tx, owner).await?;
    native_transaction!(&mut tx, connection, {
        sqlx::query(&db.sql("INSERT INTO devices (id,label,role) VALUES(?,?,?)"))
            .bind(&id)
            .bind(label)
            .bind(role)
            .execute(&mut *connection)
            .await?;
        sqlx::query(&db.sql("INSERT INTO device_owners(device,owner) VALUES(?,?)"))
            .bind(&id)
            .bind(owner)
            .execute(&mut *connection)
            .await?;
        sqlx::query(&db.sql("INSERT INTO enrollment (digest,device,expires) VALUES(?,?,?)"))
            .bind(pki::fingerprint(token.as_bytes()))
            .bind(&id)
            .bind(pki::now() + 600)
            .execute(connection)
            .await?;
    });
    tx.commit().await?;
    Ok((id, token))
}

pub async fn authorize(db: &Database, fingerprint: &str) -> Result<(Device, i64)> {
    db.authorized_device(fingerprint)
        .await?
        .ok_or_else(|| sqlx::Error::RowNotFound.into())
}

impl Database {
    /// 读取正式身份的授权状态，区分凭据不可用和存储失败。
    pub async fn authorized_device(&self, fingerprint: &str) -> Result<Option<(Device, i64)>> {
        let statement = self.sql(concat!(
            "SELECT d.id,d.label,d.role,d.rotate,c.expires FROM devices d JOIN certificates c ON c.device=d.id ",
            "LEFT JOIN device_identities i ON i.device=d.id WHERE c.fingerprint=? AND c.expires>? ",
            "AND (i.device IS NULL OR i.fingerprint=c.fingerprint) ",
            "AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=d.id) ",
            "AND NOT EXISTS(SELECT 1 FROM device_access_state s WHERE s.device=d.id AND s.enabled=0) ",
            "AND NOT EXISTS(SELECT 1 FROM device_owners o JOIN accounts a ON a.username=o.owner ",
            "LEFT JOIN account_access_state s ON s.owner=a.username WHERE o.device=d.id AND (a.role='viewer' OR s.enabled=0))",
        ));
        native_read!(self, pool, {
            let row = sqlx::query(&statement)
                .bind(fingerprint)
                .bind(pki::now())
                .fetch_optional(pool)
                .await?;
            row.map(|row| Ok((Device::from_row(&row)?, row.try_get("expires")?)))
                .transpose()
        })
    }
}

/// 只为设备的候选证书开放控制客户端持钥确认。
pub async fn authorize_control(db: &Database, fingerprint: &str) -> Result<(Device, i64)> {
    let statement = db.sql(concat!(
        "SELECT d.id,d.label,d.role,d.rotate,c.expires FROM devices d JOIN certificates c ON c.device=d.id ",
        "LEFT JOIN device_identities i ON i.device=d.id WHERE c.fingerprint=? AND c.expires>? ",
        "AND (i.device IS NULL OR i.fingerprint=c.fingerprint OR EXISTS(SELECT 1 FROM device_rotation_operations o ",
        "WHERE o.device=d.id AND o.candidate_fingerprint=c.fingerprint AND o.expected_generation=i.generation ",
        "AND o.status IN ('verifying','needs_attention'))) ",
        "AND NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=d.id) ",
        "AND NOT EXISTS(SELECT 1 FROM device_access_state s WHERE s.device=d.id AND s.enabled=0) ",
        "AND NOT EXISTS(SELECT 1 FROM device_owners o JOIN accounts a ON a.username=o.owner ",
        "LEFT JOIN account_access_state s ON s.owner=a.username WHERE o.device=d.id AND (a.role='viewer' OR s.enabled=0))",
    ));
    native_read!(db, pool, {
        let row = sqlx::query(&statement)
            .bind(fingerprint)
            .bind(pki::now())
            .fetch_one(pool)
            .await?;
        Ok((Device::from_row(&row)?, row.try_get("expires")?))
    })
}

pub async fn enroll_device(
    db: &Database,
    issuer: &Arc<pki::Issuer>,
    token: String,
    csr: String,
) -> Result<Issued> {
    ensure!(csr.len() <= 4096, "证书申请过大");
    let hash = pki::fingerprint(csr.as_bytes());
    let digest = pki::fingerprint(token.as_bytes());
    let lookup = db.sql(
        "SELECT device FROM enrollment WHERE digest=? AND expires>? AND (csr IS NULL OR csr=?)",
    );
    let device: String = native_read!(db, pool, {
        let row = sqlx::query(&lookup)
            .bind(&digest)
            .bind(pki::now())
            .bind(&hash)
            .fetch_one(pool)
            .await?;
        row.try_get_unchecked(0)?
    });
    ensure!(
        !db.device_admission_blocked(&device).await?,
        "设备当前禁止接入"
    );
    if let Some(cert) = existing(db, &device, &hash).await? {
        return Ok(cert);
    }
    let issuer = issuer.clone();
    let device_name = device.clone();
    let (chain, expires) =
        tokio::task::spawn_blocking(move || issuer.device(&device_name, &csr)).await??;
    let fingerprint = pki::fingerprint(pki::certificates(&chain)?[0].as_ref());
    let mut tx = db.begin_native_write().await?;
    db.lock_device(&mut tx, &device).await?;
    db.ensure_device_usable(&mut tx, &device).await?;
    let stored: String = native_transaction!(&mut tx, connection, {
        let affected = sqlx::query(
            &db.sql("UPDATE enrollment SET csr=? WHERE digest=? AND expires>? AND csr IS NULL"),
        )
        .bind(&hash)
        .bind(&digest)
        .bind(pki::now())
        .execute(&mut *connection)
        .await?
        .rows_affected();
        if affected == 0 {
            let authorized = sqlx::query(
                &db.sql("SELECT device FROM enrollment WHERE digest=? AND expires>? AND csr=?"),
            )
            .bind(&digest)
            .bind(pki::now())
            .bind(&hash)
            .fetch_optional(&mut *connection)
            .await?
            .map(|row| row.try_get_unchecked::<String, _>(0))
            .transpose()?;
            ensure!(
                authorized.as_deref() == Some(device.as_str()),
                "注册授权已使用或过期"
            );
        }
        sqlx::query(&db.sql("INSERT INTO certificates (fingerprint,device,csr,chain,expires) VALUES(?,?,?,?,?) ON CONFLICT(device,csr) DO NOTHING"))
        .bind(&fingerprint).bind(&device).bind(&hash).bind(&chain).bind(expires).execute(&mut *connection).await?;
        let row =
            sqlx::query(&db.sql("SELECT fingerprint FROM certificates WHERE device=? AND csr=?"))
                .bind(&device)
                .bind(&hash)
                .fetch_one(connection)
                .await?;
        row.try_get_unchecked(0)?
    });
    db.activate_enrollment(&mut tx, &device, &stored).await?;
    tx.commit().await?;
    existing(db, &device, &hash)
        .await?
        .ok_or_else(|| anyhow::anyhow!("签发记录缺失"))
}

async fn existing(db: &Database, device: &str, hash: &str) -> Result<Option<Issued>> {
    let statement =
        db.sql("SELECT chain,expires FROM certificates WHERE device=? AND csr=? AND expires>?");
    Ok(native_read!(db, pool, {
        sqlx::query_as(&statement)
            .bind(device)
            .bind(hash)
            .bind(pki::now())
            .fetch_optional(pool)
            .await?
    }))
}
