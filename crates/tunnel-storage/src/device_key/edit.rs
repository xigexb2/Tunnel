//! 修改客户端名称和登记密钥，写入时核对设备归属并记录审计。

use anyhow::{Result, ensure};
use sqlx::Row;
use uuid::Uuid;

use super::{DeviceKeyCipher, validate_client_label};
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
    /// 更新客户端是否应用普通全局安全组，并核对当前账号归属。
    pub async fn update_client_global_security(
        &self,
        owner: &str,
        device: Uuid,
        apply: bool,
    ) -> Result<bool> {
        let device = device.to_string();
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &device).await?;
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE clients SET apply_global_security_group=? WHERE id=? AND EXISTS(SELECT 1 FROM client_owners WHERE client_id=? AND owner=?)",
            )))
            .bind(i64::from(apply))
            .bind(&device)
            .bind(&device)
            .bind(owner)
            .execute(connection)
            .await?
            .rows_affected()
                == 1
        });
        tx.commit().await?;
        Ok(changed)
    }

    /// 更新客户端备注，并核对当前账号归属。
    pub async fn update_client_note(&self, owner: &str, device: Uuid, note: &str) -> Result<bool> {
        let note = note.trim();
        ensure!(
            note.len() <= 360 && !note.chars().any(char::is_control),
            "客户端备注无效"
        );
        let device = device.to_string();
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &device).await?;
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE clients SET note=? WHERE id=? AND EXISTS(SELECT 1 FROM client_owners WHERE client_id=? AND owner=?)")))
                .bind(note).bind(&device).bind(&device).bind(owner)
                .execute(connection).await?.rows_affected() == 1
        });
        tx.commit().await?;
        Ok(changed)
    }

    /// 更新当前账号所属客户端的名称，相同名称可重复提交。
    pub async fn rename_client(
        &self,
        owner: &str,
        actor: &str,
        device: Uuid,
        label: &str,
    ) -> Result<bool> {
        let label = label.trim();
        validate_client_label(label)?;
        let device = device.to_string();
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, &device).await?;
        let current: Option<String> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT c.label FROM clients c JOIN client_owners o ON o.client_id=c.id ",
                "WHERE c.id=? AND o.owner=?",
            ))))
            .bind(&device)
            .bind(owner)
            .fetch_optional(connection)
            .await?
            .map(|row| row.try_get_unchecked(0))
            .transpose()?
        });
        let Some(current) = current else {
            return Ok(false);
        };
        if current != label {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(
                    self.sql("UPDATE clients SET label=? WHERE id=?"),
                ))
                .bind(label)
                .bind(&device)
                .execute(connection)
                .await?;
            });
            self.audit_client_edit(&mut tx, actor, &device, "device_renamed")
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 原子更新既有登记密钥，串行协调领证和吊销操作。
    pub async fn update_client_key(
        &self,
        cipher: &DeviceKeyCipher,
        owner: &str,
        actor: &str,
        device: Uuid,
        key: &str,
    ) -> Result<ClientKeyUpdate> {
        let device = device.to_string();
        let sealed = cipher.seal(&device, key)?;
        let digest = pki::fingerprint(key.as_bytes());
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
                Ok(_) => {}
                Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                    return Ok(ClientKeyUpdate::Conflict);
                }
                Err(error) => return Err(error.into()),
            }
        });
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
