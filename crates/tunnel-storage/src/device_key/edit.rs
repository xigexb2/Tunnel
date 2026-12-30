//! 修改客户端资料和登记密钥，写入时核对设备归属并记录审计。

use anyhow::{Result, ensure};
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

use super::{ClientPatch, ClientUpdate, DeviceKeyCipher, certificate::PreparedCertificate};
use crate::{
    Database,
    accounts::ACCESS_AUDIT,
    pki,
    repository::{NativeTransaction, native_transaction},
};

/// 客户端登记密钥的更新结果。
pub enum ClientKeyUpdate {
    Updated,
    Missing,
    Unavailable,
    Conflict,
}

impl Database {
    /// 在同一事务核对归属并更新资料，重复提交相同值仍视为成功。
    pub async fn update_client_details(
        &self,
        owner: &str,
        actor: &str,
        device: Uuid,
        details: ClientPatch<'_>,
    ) -> Result<ClientUpdate> {
        let device = device.to_string();
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &device).await?;
        let current: Option<(String, i64)> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT c.label,c.apply_global_security_group FROM clients c ",
                "JOIN client_owners o ON o.client_id=c.id ",
                "WHERE c.id=? AND o.owner=?",
            ))))
            .bind(&device)
            .bind(owner)
            .fetch_optional(connection)
            .await?
            .map(|row| Ok::<_, sqlx::Error>((row.try_get_unchecked(0)?, row.try_get(1)?)))
            .transpose()?
        });
        let Some((label, apply)) = current else {
            return Ok(ClientUpdate::Missing);
        };
        // 空字符串用于清除备注，未提交的字段则沿用原值。
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "UPDATE clients SET label=COALESCE(?,label),note=COALESCE(?,note),",
                "apply_global_security_group=COALESCE(?,apply_global_security_group) WHERE id=?",
            ))))
            .bind(details.label)
            .bind(details.note)
            .bind(details.apply_global_security_group.map(i64::from))
            .bind(&device)
            .execute(connection)
            .await?;
        });
        if details.label.is_some_and(|value| value != label.as_str()) {
            self.audit_client_edit(&mut tx, actor, &device, "device_renamed")
                .await?;
        }
        tx.commit().await?;
        Ok(
            if details
                .apply_global_security_group
                .is_some_and(|value| value != (apply != 0))
            {
                ClientUpdate::SecurityChanged
            } else {
                ClientUpdate::Saved
            },
        )
    }

    /// 密钥替换和原生凭据重置在同一事务提交，旧身份不能凭已有私钥重新上线。
    pub async fn update_client_key(
        &self,
        cipher: &DeviceKeyCipher,
        issuer: &Arc<pki::Issuer>,
        owner: &str,
        actor: &str,
        device: Uuid,
        key: &str,
    ) -> Result<ClientKeyUpdate> {
        let device = device.to_string();
        let sealed = cipher.seal(&device, key)?;
        let digest = pki::fingerprint(key.as_bytes());
        // 先核对设备归属和类型，昂贵的签发不占用数据库写锁。
        let certificate = if self.owns_native_client(owner, &device).await? {
            Some(PreparedCertificate::issue(cipher, issuer, &device).await?)
        } else {
            None
        };
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &device).await?;
        let current: Option<Option<String>> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT k.digest FROM client_owners o LEFT JOIN client_keys k ON k.client_id=o.client_id ",
                "WHERE o.client_id=? AND o.owner=?",
            ))))
            .bind(&device)
            .bind(owner)
            .fetch_optional(connection)
            .await?
            .map(|row| row.try_get_unchecked(0))
            .transpose()?
        });
        match current {
            None => return Ok(ClientKeyUpdate::Missing),
            Some(None) => return Ok(ClientKeyUpdate::Unavailable),
            Some(Some(current)) if current == digest => return Ok(ClientKeyUpdate::Conflict),
            Some(Some(_)) => {}
        }
        ensure!(
            certificate.is_some()
                == (self.client_type_in(&mut tx, &device).await? == crate::ClientType::Native),
            "签发期间客户端类型发生变化"
        );
        // 全局摘要唯一约束裁决不同设备同时提交同一密钥的情形。
        native_transaction!(&mut tx, connection, {
            match sqlx::query(sqlx::AssertSqlSafe(
                self.sql("UPDATE client_keys SET digest=?, sealed_key=? WHERE client_id=?"),
            ))
            .bind(&digest)
            .bind(&sealed)
            .bind(&device)
            .execute(connection)
            .await
            {
                Ok(result) => ensure!(result.rows_affected() == 1, "登记密钥未更新"),
                Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                    return Ok(ClientKeyUpdate::Conflict);
                }
                Err(error) => return Err(error.into()),
            }
        });
        if let Some(certificate) = certificate {
            self.retire_client_credentials(&mut tx, &device, "登记密钥已更换，旧设备凭据已失效")
                .await?;
            self.install_client_certificate(&mut tx, &device, &certificate)
                .await?;
        }
        self.audit_client_edit(&mut tx, actor, &device, "device_key_updated")
            .await?;
        tx.commit().await?;
        Ok(ClientKeyUpdate::Updated)
    }

    /// 在写入事务内只记录操作者、设备和操作类型。
    async fn audit_client_edit(
        &self,
        tx: &mut NativeTransaction,
        actor: &str,
        device: &str,
        action: &str,
    ) -> Result<()> {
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
        Ok(())
    }
}
