//! 端口池变更在一个原生事务中完成，失败时整批回滚。

use super::PoolChange;
use crate::{Database, repository::Repository, write_queue::Lane};
use anyhow::{Result, ensure};
use sqlx::Row;
use std::collections::BTreeSet;

const SEED_POLICY: &str = "INSERT INTO ingress_port_policy(id,pool_required) SELECT 1,1 \
    WHERE NOT EXISTS(SELECT 1 FROM ingress_port_policy WHERE id=1)";
const GROUP: &str = "SELECT enabled FROM ingress_port_groups WHERE id=?";
const LOCK_GROUP: &str = "SELECT enabled FROM ingress_port_groups WHERE id=? FOR UPDATE";
const PORT: &str = "SELECT port,group_id FROM ingress_port_pool WHERE port=?";
const LOCK_PORT: &str = "SELECT port,group_id FROM ingress_port_pool WHERE port=? FOR UPDATE";
const REVOKE_WEB_GRANTS: &str = "DELETE FROM public_web_port_grants WHERE port=?";
const USED: &str = "SELECT port FROM native_port_claims WHERE port=? LIMIT 1";
const WEB_USED: &str = "SELECT port FROM public_web_ports WHERE port=? LIMIT 1";
const ADD: &str = "INSERT INTO ingress_port_pool(port,group_id,enabled) ";
const INSERT_CHUNK: usize = 400;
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
    pub(crate) async fn ensure_port_policy(&self) -> Result<()> {
        let database = self;
        native_transaction!(
            database,
            transaction,
            _external,
            async {
                sqlx::query(SEED_POLICY).execute(transaction).await?;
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
                    let exists = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*statement))
                        .bind(group)
                        .fetch_optional(&mut *transaction)
                        .await?
                        .is_some();
                    ensure!(exists, "端口组不存在");
                }
                if let PoolChange::Add(group) = change {
                    // 分段写入以限制单条语句的参数数量，所有分段仍在同一个事务中提交。
                    let ports: Vec<_> = ports.into_iter().collect();
                    for chunk in ports.chunks(INSERT_CHUNK) {
                        let mut insert = sqlx::QueryBuilder::new(ADD);
                        insert.push_values(chunk, |mut values, port| {
                            values
                                .push_bind(i64::from(*port))
                                .push_bind(group)
                                .push("1");
                        });
                        insert
                            .build()
                            .persistent(false)
                            .execute(&mut *transaction)
                            .await?;
                    }
                    return Ok(());
                }
                // 升序获取端口锁，与其他批量变更保持一致的锁顺序。
                let port_lock = self.sql(if external { LOCK_PORT } else { PORT });
                let update = self.sql(UPDATE);
                let delete = self.sql(DELETE);
                let used = self.sql(USED);
                let web_used = self.sql(WEB_USED);
                let revoke_web = self.sql(REVOKE_WEB_GRANTS);
                for port in ports {
                    let port = i64::from(port);
                    match change {
                        PoolChange::Add(_) => unreachable!(),
                        PoolChange::Update { group, enabled } => {
                            let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&*port_lock))
                                .bind(port)
                                .fetch_optional(&mut *transaction)
                                .await?
                            else {
                                anyhow::bail!("部分端口不在端口池");
                            };
                            // 旧共享授权只属于迁移时的组，不能随端口转移到其他组。
                            if let Some(next) = group
                                && row.try_get_unchecked::<String, _>("group_id")? != next
                            {
                                sqlx::query(sqlx::AssertSqlSafe(&*revoke_web))
                                    .bind(port)
                                    .execute(&mut *transaction)
                                    .await?;
                            }
                            sqlx::query(sqlx::AssertSqlSafe(&*update))
                                .bind(group)
                                .bind(enabled.map(i64::from))
                                .bind(port)
                                .execute(&mut *transaction)
                                .await?;
                        }
                        PoolChange::Delete => {
                            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*port_lock))
                                .bind(port)
                                .fetch_optional(&mut *transaction)
                                .await?;
                            let occupied =
                                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*used))
                                    .bind(port)
                                    .fetch_optional(&mut *transaction)
                                    .await?
                                    .is_some();
                            ensure!(!occupied, "请先删除或移走占用端口的映射");
                            let referenced =
                                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*web_used))
                                    .bind(port)
                                    .fetch_optional(&mut *transaction)
                                    .await?
                                    .is_some();
                            ensure!(!referenced, "请先删除或移走引用该端口的业务路由");
                            let removed = sqlx::query(sqlx::AssertSqlSafe(&*delete))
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
