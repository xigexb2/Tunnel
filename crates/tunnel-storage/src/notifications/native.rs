//! 在具体驱动中读取通知仓储所定义的 UTF-8 列。

use sqlx::{ColumnIndex, Database, Decode, Executor, Row, query::Query};

pub(super) fn query_for<'q, 'e, DB: Database>(
    _: impl Executor<'e, Database = DB>,
    sql: &'q str,
) -> Query<'q, DB, DB::Arguments> {
    sqlx::query(sqlx::AssertSqlSafe(sql))
}

pub(crate) fn text<'r, R, I, T>(row: &'r R, index: I) -> sqlx::Result<T>
where
    R: Row,
    I: ColumnIndex<R>,
    T: Decode<'r, R::Database>,
{
    // MySQL 的二进制排序规则可能把文本列报告为字节。仍由驱动校验 UTF-8。
    row.try_get_unchecked(index)
}

macro_rules! native_rows {
    ($name:ident { $($field:ident : $kind:ident $(=> $column:literal)?),* $(,)? }) => {
        native_rows!($name, sqlx::sqlite::SqliteRow { $($field: $kind $(=> $column)?),* });
        native_rows!($name, sqlx::postgres::PgRow { $($field: $kind $(=> $column)?),* });
        native_rows!($name, sqlx::mysql::MySqlRow { $($field: $kind $(=> $column)?),* });
    };
    ($name:ident, $row_type:ty { $($field:ident : $kind:ident $(=> $column:literal)?),* }) => {
        impl sqlx::FromRow<'_, $row_type> for $name {
            fn from_row(row: &$row_type) -> sqlx::Result<Self> {
                Ok(Self {
                    $($field: native_rows!(@decode $kind row, native_rows!(@column $field $(=> $column)?))?,)*
                })
            }
        }
    };
    // 展示字段由列表查询完成后统一填充，不依赖物理列。
    (@decode derived $row:ident, $column:expr) => { Ok::<_, sqlx::Error>(None) };
    (@decode text $row:ident, $column:expr) => {
        $crate::notifications::native::text($row, $column)
    };
    (@decode integer $row:ident, $column:expr) => { sqlx::Row::try_get($row, $column) };
    (@column $field:ident => $column:literal) => { $column };
    (@column $field:ident) => { stringify!($field) };
}

pub(crate) use native_rows;
