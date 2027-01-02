//! 客户端协议类型随设备在同一事务登记，旧登记默认使用原生协议。
//!
//! author: xigexb
//! data: 2026-12-12T13:35:20+08:00
//! since: 0.0.2

use crate::{
    Backend, Database, DeviceKeyCipher,
    accounts::access::admitted_device,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use zeroize::Zeroizing;

pub(crate) const NAMESPACE: &str = "client_type";

/// 每个客户端实例固定使用一种控制协议。
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ClientType {
    #[default]
    Native,
    Frp,
    Neutrino,
}

impl ClientType {
    pub(crate) fn bytes(self) -> &'static [u8] {
        match self {
            Self::Native => b"native",
            Self::Frp => b"frp",
            Self::Neutrino => b"neutrino",
        }
    }

    pub(crate) fn from_metadata(value: Option<&[u8]>) -> sqlx::Result<Self> {
        match value {
            None | Some(b"native") => Ok(Self::Native),
            Some(b"frp") => Ok(Self::Frp),
            Some(b"neutrino") => Ok(Self::Neutrino),
            _ => Err(sqlx::Error::Protocol("客户端类型记录无效".into())),
        }
    }
}

impl Database {
    /// 将字符 UUID 转为运行状态的二进制索引键，查询借助复合主键定位。
    pub(crate) fn client_type_join(&self) -> &'static str {
        match self.backend {
            Backend::Sqlite => {
                " LEFT JOIN runtime_state t ON t.namespace=? AND t.state_key=CAST(d.id AS BLOB) "
            }
            Backend::Mysql => {
                " LEFT JOIN runtime_state t ON t.namespace=? AND t.state_key=CAST(d.id AS BINARY) "
            }
            Backend::Postgres => {
                " LEFT JOIN runtime_state t ON t.namespace=? AND t.state_key=convert_to(d.id,'UTF8') "
            }
        }
    }

    /// 在同一查询内核对账号归属与原生协议身份，用于原生提供端和访问者选择。
    pub async fn owns_native_client(&self, owner: &str, device: &str) -> Result<bool> {
        let query = format!(
            "SELECT t.state_value FROM clients d JOIN client_owners o ON o.client_id=d.id {}
             WHERE o.owner=? AND d.id=?",
            self.client_type_join()
        );
        let sql = self.adapt_sql(&query);
        native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(NAMESPACE.as_bytes())
                .bind(owner)
                .bind(device)
                .fetch_optional(pool)
                .await?;
            let Some(row) = row else { return Ok(false) };
            let raw: Option<Vec<u8>> = row.try_get_unchecked(0)?;
            Ok(ClientType::from_metadata(raw.as_deref())? == ClientType::Native)
        })
    }

    /// 返回已登记客户端的类型；未知 UUID 返回空。
    pub async fn client_type(&self, device: &str) -> Result<Option<ClientType>> {
        let query = format!(
            "SELECT t.state_value FROM clients d {} WHERE d.id=?",
            self.client_type_join()
        );
        let sql = self.adapt_sql(&query);
        native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(NAMESPACE.as_bytes())
                .bind(device)
                .fetch_optional(pool)
                .await?;
            Ok(row
                .map(|r| {
                    let value: Option<Vec<u8>> = r.try_get_unchecked(0)?;
                    ClientType::from_metadata(value.as_deref())
                })
                .transpose()?)
        })
    }

    /// 调用方已在事务内确认设备存在并锁定该设备。
    pub(crate) async fn client_type_in(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<ClientType> {
        let value = self.runtime_value_in(tx, NAMESPACE, device).await?;
        Ok(ClientType::from_metadata(value.as_deref())?)
    }

    /// 保存原生映射时与配置写入共享事务，兼容端自行管理对应协议的代理。
    pub(crate) async fn ensure_native_provider_in(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<()> {
        let endpoint = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("SELECT 1 FROM ingress_endpoint_nodes WHERE id=?"),
            ))
            .bind(device)
            .fetch_optional(&mut *connection)
            .await?
            .is_some()
        });
        ensure!(!endpoint, "Endpoint 不能作为穿透业务提供端");
        ensure!(
            self.client_type_in(tx, device).await? == ClientType::Native,
            "请选择原生客户端作为映射提供端"
        );
        Ok(())
    }

    /// 仅解封协议与准入状态均匹配的设备密钥，用于校验带时间戳的 FRP 签名。
    pub async fn compat_client_key(
        &self,
        cipher: &DeviceKeyCipher,
        device: &str,
        kind: ClientType,
    ) -> Result<Option<(String, Zeroizing<String>)>> {
        ensure!(kind != ClientType::Native, "需要兼容客户端类型");
        let query = format!(
            "SELECT o.owner,k.sealed_key FROM clients d JOIN client_keys k ON k.client_id=d.id
             JOIN client_owners o ON o.client_id=d.id {} WHERE d.id=? AND t.state_value=? AND {}",
            self.client_type_join(),
            admitted_device!("d.id"),
        );
        let sql = self.adapt_sql(&query);
        native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(NAMESPACE.as_bytes())
                .bind(device)
                .bind(kind.bytes())
                .fetch_optional(pool)
                .await?;
            row.map(|row| {
                let owner: String = row.try_get_unchecked(0)?;
                let sealed: String = row.try_get_unchecked(1)?;
                Ok((owner, Zeroizing::new(cipher.open(device, &sealed)?)))
            })
            .transpose()
        })
    }

    /// 使用索引中的密钥摘要认证，从同一快照返回设备及有效属主。
    pub async fn compat_client_for_key(
        &self,
        key: &str,
        kind: ClientType,
    ) -> Result<Option<(String, String)>> {
        ensure!(kind != ClientType::Native, "需要兼容客户端类型");
        if !tunnel_protocol::device_key::valid_client_key(key) {
            return Ok(None);
        }
        let query = format!(
            "SELECT d.id,o.owner FROM client_keys k JOIN clients d ON d.id=k.client_id
             JOIN client_owners o ON o.client_id=d.id {} WHERE k.digest=? AND t.state_value=? AND {}",
            self.client_type_join(), admitted_device!("d.id"),
        );
        let sql = self.adapt_sql(&query);
        native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(NAMESPACE.as_bytes())
                .bind(tunnel_pki::fingerprint(key.as_bytes()))
                .bind(kind.bytes())
                .fetch_optional(pool)
                .await?;
            Ok(row
                .map(|row| {
                    Ok::<_, sqlx::Error>((row.try_get_unchecked(0)?, row.try_get_unchecked(1)?))
                })
                .transpose()?)
        })
    }
}
