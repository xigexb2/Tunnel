//! 根据已配置的后端选择具体驱动，在 SQLite 上共用写入许可。

use crate::{Backend, Database};

impl Database {
    /// 使用有符号整数返回计数，查询谓词中的外部参数仍须绑定。
    pub(crate) fn native_count_sql(&self, predicate: &str) -> String {
        let kind = match self.backend {
            Backend::Mysql => "SIGNED",
            _ => "BIGINT",
        };
        self.adapt_sql(&format!("SELECT CAST(COUNT(*) AS {kind}) {predicate}"))
            .into_owned()
    }
}

macro_rules! native_read {
    ($database:expr, $pool:ident, $operation:block) => {
        match $database.repository.read() {
            crate::repository::NativePool::Sqlite($pool) => $operation,
            crate::repository::NativePool::Postgres($pool) => $operation,
            crate::repository::NativePool::Mysql($pool) => $operation,
        }
    };
}

#[rustfmt::skip]
macro_rules! native_write {
    ($database:expr, $lane:expr, $connection:ident, $operation:block) => {{
        macro_rules! execute {
            ($pool:expr) => {{
                let (connection, permit) = $database.admit($lane, $pool.acquire()).await?;
                let mut connection = connection;
                let $connection = &mut *connection;
                let result: anyhow::Result<_> = async $operation.await;
                drop(connection);
                drop(permit);
                result
            }};
        }
        match $database.repository.write() {
            crate::repository::NativePool::Sqlite(pool) => execute!(pool),
            crate::repository::NativePool::Postgres(pool) => execute!(pool),
            crate::repository::NativePool::Mysql(pool) => execute!(pool),
        }
    }};
}

#[rustfmt::skip]
macro_rules! native_write_transaction {
    ($database:expr, $lane:expr, $connection:ident, $operation:block) => {{
        macro_rules! execute {
            ($begin:expr) => {{
                let (transaction, permit) = $database.admit($lane, $begin).await?;
                // 取消时先交给 SQLx 回收事务，再释放 SQLite 写入许可。
                let mut transaction = transaction;
                let $connection = &mut *transaction;
                let result: anyhow::Result<_> = async $operation.await;
                let value = result?;
                transaction.commit().await?;
                drop(permit);
                Ok::<_, anyhow::Error>(value)
            }};
        }
        match $database.repository.write() {
            crate::repository::NativePool::Sqlite(pool) => {
                execute!(pool.begin_with("BEGIN IMMEDIATE"))
            }
            crate::repository::NativePool::Postgres(pool) => execute!(pool.begin()),
            crate::repository::NativePool::Mysql(pool) => execute!(pool.begin()),
        }
    }};
}

pub(crate) use {native_read, native_write, native_write_transaction};
