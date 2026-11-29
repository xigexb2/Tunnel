//! SQLx Any 在 MySQL 协议下以字节传递 TEXT 列。

use sqlx::{ColumnIndex, Row, TypeInfo, ValueRef, any::AnyRow};

/// 只用于业务定义为 UTF-8 的列，同时兼容 MySQL TEXT 的类型元数据。
pub(crate) fn utf8<I>(row: &AnyRow, index: I) -> Result<String, sqlx::Error>
where
    I: ColumnIndex<AnyRow> + Copy,
{
    let value = row.try_get_raw(index)?;
    if value.type_info().name() == "BLOB" {
        let bytes: Vec<u8> = row.try_get(index)?;
        return String::from_utf8(bytes).map_err(|source| sqlx::Error::ColumnDecode {
            index: format!("{index:?}"),
            source: Box::new(source),
        });
    }
    row.try_get(index)
}
