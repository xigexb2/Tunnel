//! 将内置迁移语句交给对应驱动执行，保留原生列类型、错误与 SQLx 事务。

use super::MigrationSession;
use futures_util::{TryStreamExt, stream::BoxStream};
use sqlx::{
    MySql, Postgres, Row, Sqlite,
    mysql::{MySqlArguments, MySqlRow},
    postgres::{PgArguments, PgRow},
    query::Query,
    sqlite::{SqliteArguments, SqliteRow},
};

#[derive(Clone, Copy)]
pub(in crate::upgrade) enum Bind<'a> {
    Number(Option<i64>),
    Text(Option<&'a str>),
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

pub(in crate::upgrade) enum MigrationRow {
    Sqlite(SqliteRow),
    Postgres(PgRow),
    Mysql(MySqlRow),
}

impl MigrationRow {
    pub(in crate::upgrade) fn number(&self, index: usize) -> sqlx::Result<Option<i64>> {
        dispatch!(Self, self, row => row.try_get(index))
    }

    pub(in crate::upgrade) fn text(&self, index: usize) -> sqlx::Result<Option<String>> {
        match self {
            Self::Sqlite(row) => row.try_get(index),
            Self::Postgres(row) => row.try_get(index),
            // utf8mb4_bin 的文本列带 BINARY 标记，仍按 UTF-8 解码。
            Self::Mysql(row) => row.try_get_unchecked(index),
        }
    }

    pub(in crate::upgrade) fn required_number(&self, index: usize) -> sqlx::Result<i64> {
        self.number(index)?.ok_or_else(|| null_column(index))
    }

    pub(in crate::upgrade) fn required_text(&self, index: usize) -> sqlx::Result<String> {
        self.text(index)?.ok_or_else(|| null_column(index))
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
                };
            }
            query
        }
    };
}

query_for!(sqlite_query, Sqlite, SqliteArguments);
query_for!(postgres_query, Postgres, PgArguments);
query_for!(mysql_query, MySql, MySqlArguments);

impl MigrationSession<'_> {
    pub(in crate::upgrade) async fn execute(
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

    pub(in crate::upgrade) async fn fetch_optional(
        &mut self,
        sql: &str,
        bindings: &[Bind<'_>],
    ) -> sqlx::Result<Option<MigrationRow>> {
        Ok(match self {
            Self::Sqlite(connection) => sqlite_query(sql, bindings)
                .fetch_optional(&mut **connection)
                .await?
                .map(MigrationRow::Sqlite),
            Self::Postgres(connection) => postgres_query(sql, bindings)
                .fetch_optional(&mut **connection)
                .await?
                .map(MigrationRow::Postgres),
            Self::Mysql(connection) => mysql_query(sql, bindings)
                .fetch_optional(&mut **connection)
                .await?
                .map(MigrationRow::Mysql),
        })
    }

    pub(in crate::upgrade) async fn fetch_one(
        &mut self,
        sql: &str,
        bindings: &[Bind<'_>],
    ) -> sqlx::Result<MigrationRow> {
        self.fetch_optional(sql, bindings)
            .await?
            .ok_or(sqlx::Error::RowNotFound)
    }

    pub(in crate::upgrade) async fn fetch_all(
        &mut self,
        sql: &str,
        bindings: &[Bind<'_>],
    ) -> sqlx::Result<Vec<MigrationRow>> {
        self.fetch(sql, bindings).try_collect().await
    }

    pub(in crate::upgrade) fn fetch<'a>(
        &'a mut self,
        sql: &'a str,
        bindings: &[Bind<'a>],
    ) -> BoxStream<'a, sqlx::Result<MigrationRow>> {
        match self {
            Self::Sqlite(connection) => Box::pin(
                sqlite_query(sql, bindings)
                    .fetch(&mut **connection)
                    .map_ok(MigrationRow::Sqlite),
            ),
            Self::Postgres(connection) => Box::pin(
                postgres_query(sql, bindings)
                    .fetch(&mut **connection)
                    .map_ok(MigrationRow::Postgres),
            ),
            Self::Mysql(connection) => Box::pin(
                mysql_query(sql, bindings)
                    .fetch(&mut **connection)
                    .map_ok(MigrationRow::Mysql),
            ),
        }
    }
}
