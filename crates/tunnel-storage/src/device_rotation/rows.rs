//! 设备证书与轮换记录在三种原生驱动中的字段解码

use super::{DeviceRevocation, DeviceRotation, Identity};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

macro_rules! rotation_rows {
    ($backend_row:ty, $text:ident) => {
        impl FromRow<'_, $backend_row> for Identity {
            fn from_row(row: &$backend_row) -> sqlx::Result<Self> {
                Ok(Self {
                    generation: row.try_get("generation")?,
                    fingerprint: row.$text("fingerprint")?,
                    expires_at: row.try_get("expires_at")?,
                })
            }
        }

        impl FromRow<'_, $backend_row> for DeviceRotation {
            fn from_row(row: &$backend_row) -> sqlx::Result<Self> {
                Ok(Self {
                    id: row.$text("id")?,
                    status: row.$text("status")?,
                    source: row.$text("source")?,
                    actor: row.$text("actor")?,
                    expected_generation: row.try_get("expected_generation")?,
                    target_generation: row.try_get("target_generation")?,
                    old_fingerprint: row.$text("old_fingerprint")?,
                    candidate_fingerprint: row.$text("candidate_fingerprint")?,
                    candidate_expires: row.try_get("candidate_expires")?,
                    created_at: row.try_get("created_at")?,
                    updated_at: row.try_get("updated_at")?,
                    deadline: row.try_get("deadline")?,
                    drain_until: row.try_get("drain_until")?,
                    error: row.$text("error")?,
                    can_cancel: false,
                    can_retry: false,
                })
            }
        }

        impl FromRow<'_, $backend_row> for DeviceRevocation {
            fn from_row(row: &$backend_row) -> sqlx::Result<Self> {
                Ok(Self {
                    actor: row.$text("actor")?,
                    revoked_at: row.try_get("revoked_at")?,
                    generation: row.try_get("generation")?,
                    fingerprint: row.$text("fingerprint")?,
                })
            }
        }
    };
}

rotation_rows!(SqliteRow, try_get);
rotation_rows!(PgRow, try_get);
// 二进制排序规则列仍须按业务契约验证 UTF-8。
rotation_rows!(MySqlRow, try_get_unchecked);
