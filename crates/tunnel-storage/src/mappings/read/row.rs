//! 统一解析 SQLite、PostgreSQL 和 MySQL 返回的映射字段。

use crate::{
    Client, ClientMqttSummary, Mapping, MqttAuthentication, UdpPolicy,
    mappings::{relay_compression, relay_protocol, target},
};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use tunnel_protocol::proxy_protocol::Version;

pub(super) struct NativeMapping(pub(super) Mapping, pub(super) String);
pub(super) struct VisitorMapping(
    pub(super) Mapping,
    pub(super) String,
    pub(super) Option<i64>,
);
pub(super) struct BackendRow(pub(super) String, pub(super) String);

fn unsigned<T: TryFrom<i64, Error = std::num::TryFromIntError>>(
    value: i64,
    column: &str,
) -> Result<T, sqlx::Error> {
    T::try_from(value).map_err(|source| sqlx::Error::ColumnDecode {
        index: column.to_owned(),
        source: Box::new(source),
    })
}

macro_rules! mapping_fields {
    ($row:ident, $text:expr, $settings:expr, $port:expr, $udp:expr, $proxy:expr) => {
        Mapping {
            path: $text($row, "path")?,
            label: $text($row, "label")?,
            note: $text($row, "note")?,
            apply_global_security_group: $row.try_get::<i64, _>("apply_global_security_group")?
                != 0,
            apply_client_security_group: $row.try_get::<i64, _>("apply_client_security_group")?
                != 0,
            kind: $text($row, "kind")?,
            provider: $text($row, "provider")?,
            port: $port,
            udp_policy: $udp,
            business_protocols: $settings.business_protocols,
            first_data_timeout_secs: $settings.first_data_timeout_secs,
            server_speaks_first: $settings.server_speaks_first,
            target_protocol: $settings.target.target_protocol,
            target_idle_ms: $settings.target.target_idle_ms,
            target_adapter: $settings.target.target_adapter,
            proxy_protocol: $proxy,
            relay_protocol: relay_protocol::decode(&$text($row, "relay_protocol")?)?,
            relay_compression: relay_compression::decode($row.try_get("relay_compression")?)?,
            applied_revision: Some($row.try_get("runtime_revision")?),
            target: $text($row, "target")?,
            enabled: $row.try_get::<i64, _>("enabled")? != 0,
        }
    };
}

macro_rules! account_mapping_row {
    ($driver_row:ty, $text:expr) => {
        impl FromRow<'_, $driver_row> for Mapping {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let settings = target::decode_route(&$text(row, "target_settings")?)?;
                let mapping = mapping_fields!(row, $text, settings, None, None, None);
                checked_mapping(mapping)
            }
        }
    };
}

macro_rules! native_mapping_rows {
    ($driver_row:ty, $text:expr) => {
        account_mapping_row!($driver_row, $text);

        impl FromRow<'_, $driver_row> for Client {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let profile_id = $text(row, "mqtt_profile")?;
                let mqtt_access = if profile_id.is_empty() {
                    None
                } else {
                    Some(ClientMqttSummary {
                        profile_id,
                        authentication: MqttAuthentication::decode(&$text(
                            row,
                            "mqtt_authentication",
                        )?)?,
                    })
                };
                Ok(Self {
                    id: $text(row, "id")?,
                    label: $text(row, "label")?,
                    note: $text(row, "note")?,
                    apply_global_security_group: row
                        .try_get::<i64, _>("apply_global_security_group")?
                        != 0,
                    client_type: crate::ClientType::from_metadata(
                        row.try_get_unchecked::<Option<Vec<u8>>, _>("client_type")?
                            .as_deref(),
                    )?,
                    rotate: row.try_get::<Option<i64>, _>("rotate")?.unwrap_or_default(),
                    mqtt_access,
                })
            }
        }

        impl FromRow<'_, $driver_row> for NativeMapping {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                let port = unsigned(row.try_get("port")?, "port")?;
                let responses: i64 = row.try_get("udp_responses")?;
                let timeout_ms: i64 = row.try_get("udp_timeout_ms")?;
                let udp_policy = if responses == -1 && timeout_ms == -1 {
                    None
                } else {
                    Some(UdpPolicy {
                        responses: unsigned(responses, "udp_responses")?,
                        timeout_ms: unsigned(timeout_ms, "udp_timeout_ms")?,
                    })
                };
                let proxy_protocol = match row.try_get("proxy_version")? {
                    0_i64 => None,
                    1 => Some(Version::V1),
                    2 => Some(Version::V2),
                    _ => {
                        return Err(sqlx::Error::Protocol(
                            "原生映射的 PROXY 协议版本无效".into(),
                        ));
                    }
                };
                let settings = target::decode_route(&$text(row, "target_settings")?)?;
                let mapping =
                    mapping_fields!(row, $text, settings, Some(port), udp_policy, proxy_protocol);
                Ok(Self(checked_mapping(mapping)?, $text(row, "owner")?))
            }
        }

        impl FromRow<'_, $driver_row> for VisitorMapping {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self(
                    Mapping::from_row(row)?,
                    $text(row, "owner")?,
                    row.try_get("grant_expiry")?,
                ))
            }
        }

        impl FromRow<'_, $driver_row> for BackendRow {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self($text(row, "path")?, $text(row, "provider")?))
            }
        }
    };
}

/// 读取时再次校验入口与目标的组合，避免损坏的配置静默放行。
fn checked_mapping(mapping: Mapping) -> sqlx::Result<Mapping> {
    mapping
        .validate_business_protocols()
        .map_err(|reason| sqlx::Error::Protocol(reason.into()))?;
    Ok(mapping)
}

native_mapping_rows!(SqliteRow, SqliteRow::try_get::<String, _>);
native_mapping_rows!(PgRow, PgRow::try_get::<String, _>);
// MySQL 对二进制排序规则的列单独按 UTF-8 解码。
native_mapping_rows!(MySqlRow, MySqlRow::try_get_unchecked::<String, _>);
