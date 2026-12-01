//! 计量与审计按后端选择原生事务，SQLite 仍通过统一写队列准入。

macro_rules! native_traffic_transaction {
    ($db:expr, $tx:ident, $driver:ident, $body:block) => {{
        macro_rules! execute {
            ($begin:expr, $backend:ty) => {{
                type $driver = $backend;
                let (transaction, permit) = $db.admit(crate::write_queue::Lane::Traffic, $begin).await?;
                // 事务取消或失败时，先由 SQLx 安排回滚，再释放写入许可。
                let mut transaction = transaction;
                let $tx = &mut transaction;
                let result: anyhow::Result<_> = async $body.await;
                let value = result?;
                transaction.commit().await?;
                drop(permit);
                Ok::<_, anyhow::Error>(value)
            }};
        }
        match $db.repository.write() {
            crate::repository::NativePool::Sqlite(pool) => {
                execute!(pool.begin_with("BEGIN IMMEDIATE"), sqlx::Sqlite)
            }
            crate::repository::NativePool::Postgres(pool) => execute!(pool.begin(), sqlx::Postgres),
            crate::repository::NativePool::Mysql(pool) => execute!(pool.begin(), sqlx::MySql),
        }
    }};
}

pub(super) use native_traffic_transaction;
