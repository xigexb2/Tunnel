//! 将维护语句交给对应驱动，保留原生列类型、错误与事务。

use super::MaintenanceSession;
use futures_util::{TryStreamExt, stream::BoxStream};
use sqlx::{
    MySql, Postgres, Row, Sqlite,
    mysql::{MySqlArguments, MySqlRow},
    postgres::{PgArguments, PgRow},
    query::Query,
    sqlite::{SqliteArguments, SqliteRow},
};

#[derive(Clone, Copy)]
pub(in crate::database) enum Bind<'a> {
    Number(Option<i64>),
    Text(Option<&'a str>),
    Binary(&'a [u8]),
}

impl From<i64> for Bind<'_> {
    fn from(value: i64) -> Self {
        Self::Number(Some(value))
    }
}

impl<'a> From<&'a str> for Bind<'a> {
    fn from(value: &'a str) -> Self {
        Self::Text(Some(value))
    }
}

pub(in crate::database) enum MaintenanceRow {
    Sqlite(SqliteRow),
    Postgres(PgRow),
    Mysql(MySqlRow),
}

impl MaintenanceRow {
    pub(in crate::database) fn number(&self, index: usize) -> sqlx::Result<Option<i64>> {
        dispatch!(Self, self, row => row.try_get(index))
    }

    pub(in crate::database) fn text(&self, index: usize) -> sqlx::Result<Option<String>> {
        match self {
            Self::Sqlite(row) => row.try_get(index),
            Self::Postgres(row) => row.try_get(index),
            // utf8mb4_bin 的文本列带 BINARY 标记，仍按 UTF-8 解码。
            Self::Mysql(row) => row.try_get_unchecked(index),
        }
    }

    pub(in crate::database) fn required_number(&self, index: usize) -> sqlx::Result<i64> {
        self.number(index)?.ok_or_else(|| null_column(index))
    }

    pub(in crate::database) fn required_text(&self, index: usize) -> sqlx::Result<String> {
        self.text(index)?.ok_or_else(|| null_column(index))
    }

    /// 按原生二进制类型读取恢复点状态值。
    pub(in crate::database) fn required_bytes(&self, index: usize) -> sqlx::Result<Vec<u8>> {
        dispatch!(Self, self, row => row.try_get(index))
    }
}

fn null_column(index: usize) -> sqlx::Error {
    sqlx::Error::ColumnDecode {
        index: index.to_string(),
        source: Box::new(sqlx::error::UnexpectedNullError),
    }
}

macro_rules! query_for {
    ($name:ident, $database:ty, $arguments:ty) => {
        fn $name<'a>(sql: &'a str, bindings: &[Bind<'a>]) -> Query<'a, $database, $arguments> {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
            for value in bindings {
                query = match value {
                    Bind::Number(value) => query.bind(*value),
                    Bind::Text(value) => query.bind(*value),
                    Bind::Binary(value) => query.bind(*value),
                };
            }
            query
        }
    };
}

query_for!(sqlite_query, Sqlite, SqliteArguments);
query_for!(postgres_query, Postgres, PgArguments);
query_for!(mysql_query, MySql, MySqlArguments);

impl MaintenanceSession<'_> {
    /// 通过当前已加维护锁的连接读取服务端持久材料。
    pub(in crate::database) async fn runtime_bytes(
        &mut self,
        namespace: &str,
        key: &str,
    ) -> sqlx::Result<Vec<u8>> {
        let query = if matches!(self, Self::Postgres(_)) {
            "SELECT state_value FROM runtime_state WHERE namespace=$1 AND state_key=$2"
        } else {
            "SELECT state_value FROM runtime_state WHERE namespace=? AND state_key=?"
        };
        self.fetch_one(
            query,
            &[
                Bind::Binary(namespace.as_bytes()),
                Bind::Binary(key.as_bytes()),
            ],
        )
        .await?
        .required_bytes(0)
    }

    pub(in crate::database) async fn execute(
        &mut self,
        sql: &str,
        bindings: &[Bind<'_>],
    ) -> sqlx::Result<u64> {
        Ok(match self {
            Self::Sqlite(connection) => sqlite_query(sql, bindings)
                .execute(&mut **connection)
                .await?
                .rows_affected(),
            Self::Postgres(connection) => postgres_query(sql, bindings)
                .execute(&mut **connection)
                .await?
                .rows_affected(),
            Self::Mysql(connection) => mysql_query(sql, bindings)
                .execute(&mut **connection)
                .await?
                .rows_affected(),
        })
    }

    pub(in crate::database) async fn fetch_optional(
        &mut self,
        sql: &str,
        bindings: &[Bind<'_>],
    ) -> sqlx::Result<Option<MaintenanceRow>> {
        Ok(match self {
            Self::Sqlite(connection) => sqlite_query(sql, bindings)
                .fetch_optional(&mut **connection)
                .await?
                .map(MaintenanceRow::Sqlite),
            Self::Postgres(connection) => postgres_query(sql, bindings)
                .fetch_optional(&mut **connection)
                .await?
                .map(MaintenanceRow::Postgres),
            Self::Mysql(connection) => mysql_query(sql, bindings)
                .fetch_optional(&mut **connection)
                .await?
                .map(MaintenanceRow::Mysql),
        })
    }

    pub(in crate::database) async fn fetch_one(
        &mut self,
        sql: &str,
        bindings: &[Bind<'_>],
    ) -> sqlx::Result<MaintenanceRow> {
        self.fetch_optional(sql, bindings)
            .await?
            .ok_or(sqlx::Error::RowNotFound)
    }

    pub(in crate::database) async fn fetch_all(
        &mut self,
        sql: &str,
        bindings: &[Bind<'_>],
    ) -> sqlx::Result<Vec<MaintenanceRow>> {
        self.fetch(sql, bindings).try_collect().await
    }

    pub(in crate::database) fn fetch<'a>(
        &'a mut self,
        sql: &'a str,
        bindings: &[Bind<'a>],
    ) -> BoxStream<'a, sqlx::Result<MaintenanceRow>> {
        match self {
            Self::Sqlite(connection) => Box::pin(
                sqlite_query(sql, bindings)
                    .fetch(&mut **connection)
                    .map_ok(MaintenanceRow::Sqlite),
            ),
            Self::Postgres(connection) => Box::pin(
                postgres_query(sql, bindings)
                    .fetch(&mut **connection)
                    .map_ok(MaintenanceRow::Postgres),
            ),
            Self::Mysql(connection) => Box::pin(
                mysql_query(sql, bindings)
                    .fetch(&mut **connection)
                    .map_ok(MaintenanceRow::Mysql),
            ),
        }
    }
}
