//! 端口池变更在一个原生事务中完成，失败时整批回滚。

use super::PoolChange;
use crate::{Database, repository::Repository, write_queue::Lane};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

const POLICY: &str = "UPDATE ingress_port_policy SET pool_required=? WHERE id=1";
const SEED_POLICY: &str = "INSERT INTO ingress_port_policy(id,pool_required) SELECT 1,0 \
    WHERE NOT EXISTS(SELECT 1 FROM ingress_port_policy WHERE id=1)";
const SEED_GROUP: &str = "INSERT INTO ingress_port_groups(id,name,enabled,scope,assignee) \
    SELECT ?,?,1,'global','' WHERE NOT EXISTS(SELECT 1 FROM ingress_port_groups WHERE id=?)";
const GROUP: &str = "SELECT enabled FROM ingress_port_groups WHERE id=?";
const LOCK_GROUP: &str = "SELECT enabled FROM ingress_port_groups WHERE id=? FOR UPDATE";
const PORT: &str = "SELECT port FROM ingress_port_pool WHERE port=?";
const LOCK_PORT: &str = "SELECT port FROM ingress_port_pool WHERE port=? FOR UPDATE";
const USED: &str = "SELECT port FROM native_port_claims WHERE port=? LIMIT 1";
const ADD: &str = "INSERT INTO ingress_port_pool(port,group_id,enabled) VALUES(?,?,1)";
const UPDATE: &str = "UPDATE ingress_port_pool SET group_id=COALESCE(?,group_id),enabled=COALESCE(?,enabled) WHERE port=?";
const DELETE: &str = "DELETE FROM ingress_port_pool WHERE port=?";

// 事务始终在取得 SQLite 写队列许可后启动，出错时先安排驱动回滚。
macro_rules! native_transaction {
    ($database:ident, $transaction:ident, $external:ident, $operation:expr) => {{
        macro_rules! execute {
            ($connect:expr, $lock_rows:expr) => {{
                let admission = $database.admit(Lane::Management, $connect).await?;
                let permit = admission.1;
                let mut transaction = admission.0;
                let $external = $lock_rows;
                let $transaction = &mut *transaction;
                let result = $operation;
                match result {
                    Ok(value) => {
                        transaction.commit().await?;
                        drop(permit);
                        Ok(value)
                    }
                    Err(error) => {
                        transaction.rollback().await?;
                        drop(permit);
                        Err(error)
                    }
                }
            }};
        }
        match &$database.repository {
            Repository::Sqlite(repository) => {
                execute!(repository.write.begin_with("BEGIN IMMEDIATE"), false)
            }
            Repository::Postgres(repository) => execute!(repository.pool.begin(), true),
            Repository::Mysql(repository) => execute!(repository.pool.begin(), true),
        }
    }};
}

impl Database {
    pub(crate) async fn ensure_port_resources(&self, default_group: &str) -> Result<()> {
        let database = self;
        let statement = self.sql(SEED_GROUP);
        native_transaction!(
            database,
            transaction,
            _external,
            async {
                sqlx::query(SEED_POLICY).execute(&mut *transaction).await?;
                sqlx::query(&statement)
                    .bind(default_group)
                    .bind("默认全局组")
                    .bind(default_group)
                    .execute(transaction)
                    .await?;
                Ok(())
            }
            .await
        )
    }

    pub async fn set_port_pool_required(&self, required: bool) -> Result<()> {
        let database = self;
        let statement = self.sql(POLICY);
        native_transaction!(
            database,
            transaction,
            _external,
            async {
                sqlx::query(&statement)
                    .bind(i64::from(required))
                    .execute(transaction)
                    .await?;
                Ok(())
            }
            .await
        )
    }

    pub(crate) async fn change_port_pool(
        &self,
        ports: BTreeSet<u16>,
        change: PoolChange<'_>,
    ) -> Result<()> {
        let database = self;
        native_transaction!(
            database,
            transaction,
            external,
            async {
                let group = match change {
                    PoolChange::Add(group) => Some(group),
                    PoolChange::Update { group, .. } => group,
                    PoolChange::Delete => None,
                };
                if let Some(group) = group {
                    let statement = self.sql(if external { LOCK_GROUP } else { GROUP });
                    let exists = sqlx::query_scalar::<_, i64>(&statement)
                        .bind(group)
                        .fetch_optional(&mut *transaction)
                        .await?
                        .is_some();
                    ensure!(exists, "端口组不存在");
                }
                // 升序获取端口锁，与其他批量变更保持一致的锁顺序。
                let port_lock = self.sql(if external { LOCK_PORT } else { PORT });
                let add = self.sql(ADD);
                let update = self.sql(UPDATE);
                let delete = self.sql(DELETE);
                let used = self.sql(USED);
                for port in ports {
                    let port = i64::from(port);
                    match change {
                        PoolChange::Add(group) => {
                            sqlx::query(&add)
                                .bind(port)
                                .bind(group)
                                .execute(&mut *transaction)
                                .await?;
                        }
                        PoolChange::Update { group, enabled } => {
                            let exists = sqlx::query_scalar::<_, i64>(&port_lock)
                                .bind(port)
                                .fetch_optional(&mut *transaction)
                                .await?
                                .is_some();
                            ensure!(exists, "部分端口不在端口池");
                            sqlx::query(&update)
                                .bind(group)
                                .bind(enabled.map(i64::from))
                                .bind(port)
                                .execute(&mut *transaction)
                                .await?;
                        }
                        PoolChange::Delete => {
                            let occupied = sqlx::query_scalar::<_, i64>(&used)
                                .bind(port)
                                .fetch_optional(&mut *transaction)
                                .await?
                                .is_some();
                            ensure!(!occupied, "请先删除或移走占用端口的映射");
                            let removed = sqlx::query(&delete)
                                .bind(port)
                                .execute(&mut *transaction)
                                .await?;
                            ensure!(removed.rows_affected() == 1, "部分端口不在端口池");
                        }
                    }
                }
                Ok(())
            }
            .await
        )
    }
}
