//! 持久化客户端 MQTT 接入绑定与凭据引用。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::{
    Database,
    accounts::access::admitted_device,
    repository::{NativeTransaction, native_read, native_transaction},
};

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS client_mqtt_access (
    client_id VARCHAR(36) PRIMARY KEY, profile_id VARCHAR(80) NOT NULL,
    authentication VARCHAR(16) NOT NULL, credential_ref VARCHAR(80),
    UNIQUE(profile_id, credential_ref), FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE
);";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MqttAuthentication {
    Independent,
    Shared,
}

impl MqttAuthentication {
    fn as_str(self) -> &'static str {
        match self {
            Self::Independent => "independent",
            Self::Shared => "shared",
        }
    }

    pub(crate) fn decode(value: &str) -> sqlx::Result<Self> {
        match value {
            "independent" => Ok(Self::Independent),
            "shared" => Ok(Self::Shared),
            _ => Err(sqlx::Error::Protocol("客户端 MQTT 认证方式无效".into())),
        }
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientMqttBinding {
    pub profile_id: String,
    pub authentication: MqttAuthentication,
    pub credential_ref: Option<String>,
}

impl ClientMqttBinding {
    fn valid(&self) -> bool {
        valid_mqtt_identifier(&self.profile_id)
            && match self.authentication {
                MqttAuthentication::Independent => self
                    .credential_ref
                    .as_deref()
                    .is_some_and(valid_mqtt_identifier),
                MqttAuthentication::Shared => self.credential_ref.is_none(),
            }
    }
}

/// 标识统一使用小写 ASCII，避免数据库排序规则造成引用冲突。
pub fn valid_mqtt_identifier(value: &str) -> bool {
    (1..=80).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

#[derive(Clone, Eq, PartialEq)]
pub struct ClientMqttAccess {
    pub client_id: String,
    pub owner: String,
    pub binding: ClientMqttBinding,
}

#[derive(Clone)]
pub struct ClientMqttSummary {
    pub profile_id: String,
    pub authentication: MqttAuthentication,
}

#[derive(Debug)]
pub struct MqttCredentialInUse;

impl std::fmt::Display for MqttCredentialInUse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("此客户端 MQTT 凭据已被使用")
    }
}

impl std::error::Error for MqttCredentialInUse {}

const ACCESS_SELECT: &str =
    "SELECT a.client_id,o.owner,a.profile_id,a.authentication,a.credential_ref
    FROM client_mqtt_access a JOIN client_owners o ON o.client_id=a.client_id";

macro_rules! access_row {
    ($row:expr) => {{
        let row = $row;
        let authentication: String = row.try_get_unchecked("authentication")?;
        let binding = ClientMqttBinding {
            profile_id: row.try_get_unchecked("profile_id")?,
            authentication: MqttAuthentication::decode(&authentication)?,
            credential_ref: row.try_get_unchecked("credential_ref")?,
        };
        ensure!(binding.valid(), "客户端 MQTT 接入配置无效");
        Ok(ClientMqttAccess {
            client_id: row.try_get_unchecked("client_id")?,
            owner: row.try_get_unchecked("owner")?,
            binding,
        })
    }};
}

impl Database {
    pub async fn mqtt_profile_in_use(&self, profile: &str) -> Result<bool> {
        native_read!(self, pool, {
            Ok(sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(
                self.sql("SELECT client_id FROM client_mqtt_access WHERE profile_id=? LIMIT 1"),
            ))
            .bind(profile)
            .fetch_optional(pool)
            .await?
            .is_some())
        })
    }

    pub async fn client_mqtt_mode(&self, owner: &str, client_id: &str) -> Result<Option<bool>> {
        native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT COALESCE(a.client_id,'') AS mqtt_client_id FROM client_owners o \
                LEFT JOIN client_mqtt_access a ON a.client_id=o.client_id \
                WHERE o.owner=? AND o.client_id=?",
            )))
            .bind(owner)
            .bind(client_id)
            .fetch_optional(pool)
            .await?
            .map(|row| {
                let mqtt_client_id: String = row.try_get_unchecked("mqtt_client_id")?;
                Ok(!mqtt_client_id.is_empty())
            })
            .transpose()
        })
    }

    pub async fn client_mqtt_access(&self, client_id: &str) -> Result<Option<ClientMqttAccess>> {
        let query = format!("{ACCESS_SELECT} WHERE a.client_id=?");
        let sql = self.adapt_sql(&query);
        native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(client_id)
                .fetch_optional(pool)
                .await?
                .map(|row| access_row!(row))
                .transpose()
        })
    }

    /// 只调度当前可接入的客户端，使暂停、恢复和吊销同步影响 Broker 订阅。
    pub async fn client_mqtt_access_batch(
        &self,
        after: &str,
        limit: i64,
    ) -> Result<Vec<ClientMqttAccess>> {
        let query = format!(
            "{ACCESS_SELECT} WHERE a.client_id>? AND {} ORDER BY a.client_id LIMIT ?",
            admitted_device!("a.client_id"),
        );
        let sql = self.adapt_sql(&query);
        native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(after)
                .bind(limit.clamp(1, 500))
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| access_row!(row))
                .collect()
        })
    }

    pub(crate) async fn insert_client_mqtt_access(
        &self,
        tx: &mut NativeTransaction,
        client_id: &str,
        binding: &ClientMqttBinding,
    ) -> Result<()> {
        ensure!(binding.valid(), "客户端 MQTT 接入配置无效");
        let result = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO client_mqtt_access(client_id,profile_id,authentication,credential_ref) VALUES(?,?,?,?)",
            )))
            .bind(client_id)
            .bind(&binding.profile_id)
            .bind(binding.authentication.as_str())
            .bind(binding.credential_ref.as_deref())
            .execute(connection)
            .await
            .map(|_| ())
        });
        if result
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(|error| error.is_unique_violation())
        {
            return Err(MqttCredentialInUse.into());
        }
        Ok(result?)
    }
}
