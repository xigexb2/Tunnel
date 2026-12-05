//! 首次部署登记使用原生读写连接和唯一键仲裁。

use super::{NativeTransaction, Repository, native_transaction};
use crate::{Database, database::managed_bootstrap::BootstrapBinding};
use anyhow::{Context, Result};
use sqlx::Row;

const BINDING: &str =
    "SELECT installation_id,database_nonce,material_digest FROM managed_bootstrap WHERE id=1";
const HAS_SECURITY_STATE: &str =
    "SELECT EXISTS(SELECT 1 FROM clients) OR EXISTS(SELECT 1 FROM notification_channels)";

/// 以材料摘要索引数据库中已经校验的托管安全材料
pub const MANAGED_MATERIAL_NAMESPACE: &str = "managed-material";
/// 独立保存不会随 Tunnel CA 一起轮换的设备密钥包装密钥
pub const DEVICE_KEY_SECRET: (&str, &str) = ("security", "device-key-secret");
const MATERIAL_RECEIPTS_NAMESPACE: &str = "managed-material-receipt";

impl Database {
    /// 唯一键仲裁首次安装。安装标识、材料和设备包装密钥在同一事务提交
    pub async fn initialize_managed_bootstrap(
        &self,
        installation_id: &str,
        digest: &str,
        material: &[u8],
        device_key: &[u8],
    ) -> Result<bool> {
        let nonce = tunnel_pki::random_secret();
        let mut tx = self.begin_native_write().await?;
        let inserted = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO managed_bootstrap(id,installation_id,database_nonce,material_digest) VALUES(1,?,?,?)",
            )))
            .bind(installation_id)
            .bind(&nonce)
            .bind(digest)
            .execute(connection)
            .await
            .map(|_| ())
        });
        match inserted {
            Ok(()) => {}
            Err(error)
                if error
                    .as_database_error()
                    .is_some_and(|error| error.is_unique_violation()) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        }
        self.set_runtime_value_in(&mut tx, MANAGED_MATERIAL_NAMESPACE, digest, material)
            .await?;
        self.set_runtime_value_in(
            &mut tx,
            DEVICE_KEY_SECRET.0,
            DEVICE_KEY_SECRET.1,
            device_key,
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// 以原代次和操作编号查找本次轮换已提交的候选摘要
    pub async fn managed_material_receipt(
        &self,
        current: &str,
        operation: &str,
    ) -> Result<Option<String>> {
        self.runtime_value(
            MATERIAL_RECEIPTS_NAMESPACE,
            &format!("{current}:{operation}"),
        )
        .await?
        .map(String::from_utf8)
        .transpose()
        .context("托管轮换回执无效")
    }

    /// 候选材料和重试回执同事务提交，激活仍由轮换操作另行仲裁
    pub async fn stage_managed_material(
        &self,
        current: &str,
        operation: &str,
        digest: &str,
        material: &[u8],
    ) -> Result<String> {
        let key = format!("{current}:{operation}");
        let mut tx = self.lock_native_notifications().await?;
        if let Some(receipt) = self
            .runtime_value_in(&mut tx, MATERIAL_RECEIPTS_NAMESPACE, &key)
            .await?
        {
            return String::from_utf8(receipt).context("托管轮换回执无效");
        }
        self.set_runtime_value_in(&mut tx, MANAGED_MATERIAL_NAMESPACE, digest, material)
            .await?;
        self.set_runtime_value_in(
            &mut tx,
            MATERIAL_RECEIPTS_NAMESPACE,
            &key,
            digest.as_bytes(),
        )
        .await?;
        tx.commit().await?;
        Ok(digest.to_owned())
    }

    /// 激活前核对候选确实属于本轮换及基线，且对应的完整材料仍存在
    pub(crate) async fn managed_candidate_ready(
        &self,
        tx: &mut NativeTransaction,
        current: &str,
        operation: &str,
        digest: &str,
    ) -> Result<bool> {
        let key = format!("{current}:{operation}");
        let receipt = self
            .runtime_value_in(tx, MATERIAL_RECEIPTS_NAMESPACE, &key)
            .await?;
        if receipt.as_deref() != Some(digest.as_bytes()) {
            return Ok(false);
        }
        Ok(self
            .runtime_value_in(tx, MANAGED_MATERIAL_NAMESPACE, digest)
            .await?
            .is_some_and(|payload| tunnel_pki::fingerprint(&payload) == digest))
    }

    pub async fn bootstrap_binding(&self) -> Result<Option<BootstrapBinding>> {
        Ok(match &self.repository {
            Repository::Sqlite(repository) => {
                sqlx::query_as(BINDING)
                    .fetch_optional(&repository.read)
                    .await?
            }
            Repository::Postgres(repository) => {
                sqlx::query_as(BINDING)
                    .fetch_optional(&repository.pool)
                    .await?
            }
            Repository::Mysql(repository) => sqlx::query(BINDING)
                .fetch_optional(&repository.pool)
                .await?
                .map(|row| {
                    Ok::<_, sqlx::Error>(BootstrapBinding {
                        installation_id: row.try_get_unchecked(0)?,
                        database_nonce: row.try_get_unchecked(1)?,
                        material_digest: row.try_get_unchecked(2)?,
                    })
                })
                .transpose()?,
        })
    }

    /// 存在已登记设备或通知时，必须找回对应的数据库安全材料
    pub async fn has_bootstrap_security_state(&self) -> Result<bool> {
        Ok(match &self.repository {
            Repository::Sqlite(repository) => {
                sqlx::query_scalar(HAS_SECURITY_STATE)
                    .fetch_one(&repository.read)
                    .await?
            }
            Repository::Postgres(repository) => {
                sqlx::query_scalar(HAS_SECURITY_STATE)
                    .fetch_one(&repository.pool)
                    .await?
            }
            Repository::Mysql(repository) => {
                sqlx::query_scalar(HAS_SECURITY_STATE)
                    .fetch_one(&repository.pool)
                    .await?
            }
        })
    }
}
