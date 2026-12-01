//! 数据库轮换记录保留文本的 UTF-8 校验与数字的类型校验。

use super::{GatewayRotationOperation, material::Operation};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

macro_rules! rotation_rows {
    ($row_type:ty, $text:ident) => {
        impl FromRow<'_, $row_type> for GatewayRotationOperation {
            fn from_row(row: &$row_type) -> sqlx::Result<Self> {
                Ok(Self {
                    id: row.$text("id")?,
                    expected_generation: row.$text("expected_generation")?,
                    generation: row.$text("generation")?,
                    trigger_kind: row.$text("trigger_kind")?,
                    actor: row.$text("actor")?,
                    action: row.$text("action")?,
                    status: row.$text("status")?,
                    requested_at: row.try_get("requested_at")?,
                    updated_at: row.try_get("updated_at")?,
                    error: row.$text("error")?,
                })
            }
        }

        impl FromRow<'_, $row_type> for Operation {
            fn from_row(row: &$row_type) -> sqlx::Result<Self> {
                Ok(Self {
                    id: row.$text("id")?,
                    resource: row.$text("resource")?,
                    action: row.$text("action")?,
                    actor: row.$text("actor")?,
                    source: row.$text("source")?,
                    expected_generation: row.$text("expected_generation")?,
                    target_generation: row.$text("target_generation")?,
                    status: row.$text("status")?,
                    revision: row.try_get("revision")?,
                    updated_at: row.try_get("updated_at")?,
                    cursor_id: row.$text("cursor_id")?,
                    scanned: row.try_get("scanned")?,
                    changed: row.try_get("changed")?,
                    result_code: row.$text("result_code")?,
                })
            }
        }
    };
}

rotation_rows!(SqliteRow, try_get);
rotation_rows!(PgRow, try_get);
// MySQL 的二进制排序规则为字符列设置二进制标记，字符内容仍由驱动校验 UTF-8。
rotation_rows!(MySqlRow, try_get_unchecked);
