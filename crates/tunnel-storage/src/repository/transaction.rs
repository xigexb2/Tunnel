//! 跨仓储操作共用同一个原生事务，SQLite 事务同时持有写入许可。

use super::NativePool;
use crate::{
    Database,
    write_queue::{Lane, Permit},
};
use sqlx::{MySql, Postgres, Sqlite, Transaction};

pub(crate) struct NativeTransaction {
    driver: DriverTransaction,
    _permit: Option<Permit>,
}

pub(crate) enum DriverTransaction {
    Sqlite(Transaction<'static, Sqlite>),
    Postgres(Transaction<'static, Postgres>),
    Mysql(Transaction<'static, MySql>),
}

impl NativeTransaction {
    pub(crate) fn driver_mut(&mut self) -> &mut DriverTransaction {
        &mut self.driver
    }

    pub(crate) async fn commit(self) -> sqlx::Result<()> {
        match self.driver {
            DriverTransaction::Sqlite(tx) => tx.commit().await,
            DriverTransaction::Postgres(tx) => tx.commit().await,
            DriverTransaction::Mysql(tx) => tx.commit().await,
        }
    }
}

macro_rules! native_transaction {
    ($transaction:expr, $connection:ident, $operation:block) => {{
        use $crate::repository::DriverTransaction;
        match ($transaction).driver_mut() {
            DriverTransaction::Sqlite(tx) => {
                let $connection = &mut **tx;
                $operation
            }
            DriverTransaction::Postgres(tx) => {
                let $connection = &mut **tx;
                $operation
            }
            DriverTransaction::Mysql(tx) => {
                let $connection = &mut **tx;
                $operation
            }
        }
    }};
}

pub(crate) use native_transaction;

impl Database {
    pub(crate) async fn begin_native_read(&self) -> sqlx::Result<NativeTransaction> {
        let driver = match self.repository.read() {
            NativePool::Sqlite(pool) => DriverTransaction::Sqlite(pool.begin().await?),
            // 多条查询读取同一快照，避免配置和回执来自不同版本。
            NativePool::Postgres(pool) => DriverTransaction::Postgres(
                pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    .await?,
            ),
            NativePool::Mysql(pool) => {
                DriverTransaction::Mysql(pool.begin_with("START TRANSACTION READ ONLY").await?)
            }
        };
        Ok(NativeTransaction {
            driver,
            _permit: None,
        })
    }

    pub(crate) async fn begin_native_write(&self) -> sqlx::Result<NativeTransaction> {
        self.begin_native_in_lane(Lane::Management).await
    }

    pub(crate) async fn begin_native_traffic_write(&self) -> sqlx::Result<NativeTransaction> {
        self.begin_native_in_lane(Lane::Traffic).await
    }

    async fn begin_native_in_lane(&self, lane: Lane) -> sqlx::Result<NativeTransaction> {
        let (driver, permit) = self
            .admit(lane, async {
                match self.repository.write() {
                    NativePool::Sqlite(pool) => pool
                        .begin_with("BEGIN IMMEDIATE")
                        .await
                        .map(DriverTransaction::Sqlite),
                    NativePool::Postgres(pool) => {
                        pool.begin().await.map(DriverTransaction::Postgres)
                    }
                    NativePool::Mysql(pool) => pool.begin().await.map(DriverTransaction::Mysql),
                }
            })
            .await?;
        Ok(NativeTransaction {
            driver,
            _permit: permit,
        })
    }
}
