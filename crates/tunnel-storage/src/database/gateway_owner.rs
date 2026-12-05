//! 通过数据库会话锁约束单个运行网关，拒绝并行启动和失效会话。
//!
//! 创建时间：2026-12-05T17:51:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::connection::{MaintenanceConnection, RuntimeConnection};
use crate::{Backend, Database, repository::NativePool};
use anyhow::{Context, Result, ensure};
use sqlx::{MySqlPool, PgPool};
use std::time::Duration;
use tokio::{
    sync::{Mutex, watch},
    task::JoinHandle,
    time,
};
use uuid::Uuid;

mod health;

/// 锁检查和首次取得运行权的最长查询等待时间。
const CHECK_TIMEOUT: Duration = Duration::from_secs(3);
/// 持锁连接的检查间隔，数据库连接中断时停止当前服务。
const CHECK_INTERVAL: Duration = Duration::from_secs(2);
/// 终止上一业务连接池的等待上限。
const DRAIN_TIMEOUT: Duration = Duration::from_secs(8);
/// MySQL 业务会话槽位为连接池和服务端延迟回收分别保留容量。
const MYSQL_SLOTS: i64 = 2 * crate::repository::EXTERNAL_CONNECTIONS as i64;

/// PostgreSQL 运行权锁键与维护锁使用同一命名空间的独立编号。
const POSTGRES_OWNER: &str =
    "SELECT CASE WHEN pg_try_advisory_lock(1414876750,5) THEN 1::bigint ELSE 0::bigint END";
/// PostgreSQL 启动门仅在上一进程的网关连接已退出时可取得。
const POSTGRES_DRAIN: &str =
    "SELECT CASE WHEN pg_try_advisory_lock(1414876750,6) THEN 1::bigint ELSE 0::bigint END";
/// PostgreSQL 业务会话在退出之前共享同一个排空锁。
const POSTGRES_RUNTIME: &str =
    "SELECT CASE WHEN pg_try_advisory_lock_shared(1414876750,6) THEN 1::bigint ELSE 0::bigint END";
/// PostgreSQL 启动检查完成后释放排空锁，开放本进程业务连接。
const POSTGRES_UNGATE: &str =
    "SELECT CASE WHEN pg_advisory_unlock(1414876750,6) THEN 1::bigint ELSE 0::bigint END";
/// PostgreSQL 使用本次连接的随机锁标识核验当前运行权所属会话。
const POSTGRES_MARK: &str =
    "SELECT CASE WHEN pg_try_advisory_lock($1::bigint) THEN 1::bigint ELSE 0::bigint END";
/// PostgreSQL 同时核对数据库、运行权和随机锁，排除数据库重启后重用的会话编号。
const POSTGRES_VERIFY: &str = "
    SELECT CASE WHEN EXISTS(
        SELECT 1 FROM pg_locks guard_lock
        JOIN pg_locks mark ON mark.pid=guard_lock.pid AND mark.database=guard_lock.database
        WHERE guard_lock.locktype='advisory' AND guard_lock.granted
          AND guard_lock.database=(SELECT oid FROM pg_database WHERE datname=current_database())
          AND guard_lock.classid=1414876750 AND guard_lock.objid=5 AND guard_lock.objsubid=2
          AND mark.locktype='advisory' AND mark.granted AND mark.objsubid=1
          AND mark.classid::bigint=(($1::bigint >> 32) & 4294967295)
          AND mark.objid::bigint=($1::bigint & 4294967295)
    ) THEN 1::bigint ELSE 0::bigint END";

/// MySQL 运行权锁按当前数据库命名。
const MYSQL_OWNER: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:gw:o:',MD5(DATABASE())),0) AS SIGNED)";
/// MySQL 串行化运行权检查和网关物理连接登记。
const MYSQL_GATE: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:gw:g:',MD5(DATABASE())),1) AS SIGNED)";
/// MySQL 完成业务会话登记后开放连接准入。
const MYSQL_UNGATE: &str =
    "SELECT CAST(RELEASE_LOCK(CONCAT('xigexb-tunnel:gw:g:',MD5(DATABASE()))) AS SIGNED)";
/// 在一次查询中检查全部 MySQL 会话槽位，锁状态未知时视为未排空。
const MYSQL_DRAINED: &str = "
    WITH RECURSIVE slots(slot) AS (
        SELECT 0 UNION ALL SELECT slot+1 FROM slots WHERE slot+1 < ?
    )
    SELECT CAST(MIN(COALESCE(
        IS_FREE_LOCK(CONCAT('xigexb-tunnel:gw:r:',MD5(DATABASE()),':',slot)),0
    )) AS SIGNED) FROM slots";
/// MySQL 业务物理连接在退出前持有唯一的运行槽位。
const MYSQL_RUNTIME: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:gw:r:',MD5(DATABASE()),':',?),0) AS SIGNED)";
/// MySQL 以随机锁名标识本次持锁连接，避免会话编号重用。
const MYSQL_MARK: &str = "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:gw:i:',?),0) AS SIGNED)";
/// MySQL 确认运行权和随机锁标识由同一个存活会话持有。
const MYSQL_VERIFY: &str = "
    SELECT CAST(IS_USED_LOCK(CONCAT('xigexb-tunnel:gw:o:',MD5(DATABASE()))) =
        IS_USED_LOCK(CONCAT('xigexb-tunnel:gw:i:',?)) AS SIGNED)";

/// 持有外部数据库运行权，并在常驻运行时内监督该连接。
///
/// 调用方须在监听、数据库业务连接和维护任务退出后才释放守卫。
pub struct GatewayDatabaseGuard {
    url: String,
    backend: Backend,
    owner: GatewayOwner,
    monitor: JoinHandle<()>,
    pool: Mutex<Option<GatewayPool>>,
}

/// 在业务运行时退出后显式收回的外部数据库连接池句柄。
enum GatewayPool {
    Postgres(PgPool),
    Mysql(MySqlPool),
}

/// 与本次持锁连接绑定的业务连接准入凭据。
#[derive(Clone)]
pub(crate) struct GatewayOwner {
    marker: i64,
    lost: watch::Receiver<bool>,
}

impl GatewayDatabaseGuard {
    /// 清点上一网关的会话后尝试一次取得运行权，成功时保持连接。
    ///
    /// # Errors
    /// 已有运行网关、上一实例仍在排空、连接或锁操作失败时返回错误。
    pub async fn acquire(url: &str, backend: Backend) -> Result<Self> {
        ensure!(
            !matches!(backend, Backend::Sqlite),
            "SQLite 使用数据卷网关锁"
        );
        let mut connection = MaintenanceConnection::connect(url, backend).await?;
        let marker = Uuid::new_v4().as_u128() as i64;
        time::timeout(CHECK_TIMEOUT, claim(&mut connection, backend, marker))
            .await
            .context("取得网关数据库运行权超时")??;
        let (status, lost) = watch::channel(false);
        let owner = GatewayOwner { marker, lost };
        let monitor = tokio::spawn(monitor_owner(connection, backend, owner.clone(), status));
        Ok(Self {
            url: url.to_owned(),
            backend,
            owner,
            monitor,
            pool: Mutex::new(None),
        })
    }

    /// 打开本进程的网关仓储，所有物理连接都受本次运行权约束。
    pub async fn open_database(&self) -> Result<Database> {
        let mut pool = self.pool.lock().await;
        self.ensure_owned()?;
        ensure!(pool.is_none(), "必须先排空上一网关数据库连接池");
        let database =
            Database::open_versioned(&self.url, self.backend, None, Some(self.owner.clone()))
                .await?;
        *pool = Some(match database.repository.write() {
            NativePool::Postgres(pool) => GatewayPool::Postgres(pool.clone()),
            NativePool::Mysql(pool) => GatewayPool::Mysql(pool.clone()),
            NativePool::Sqlite(_) => unreachable!("外部网关运行权只支持 PostgreSQL 和 MySQL"),
        });
        Ok(database)
    }

    /// 在业务运行时退出后关闭连接池，确认数据库已释放上一代的物理会话锁。
    ///
    /// # Errors
    /// 连接未能排空、等待超时或运行权已丢失时返回错误。
    pub async fn drain_database(&self) -> Result<()> {
        let mut pool = self.pool.lock().await;
        time::timeout(DRAIN_TIMEOUT, async {
            match pool.as_ref() {
                Some(GatewayPool::Postgres(pool)) => pool.close().await,
                Some(GatewayPool::Mysql(pool)) => pool.close().await,
                None => {}
            }
            self.ensure_owned()?;
            let mut connection = MaintenanceConnection::connect(&self.url, self.backend).await?;
            self.owner.verify(&mut connection, self.backend).await?;
            let gate = match self.backend {
                Backend::Postgres => POSTGRES_DRAIN,
                Backend::Mysql => MYSQL_GATE,
                Backend::Sqlite => unreachable!("外部网关运行权只支持 PostgreSQL 和 MySQL"),
            };
            // 连接池已关闭，等待驱动处理断开消息和数据库释放会话锁。
            while !connection.flag(gate, None).await? {
                time::sleep(Duration::from_millis(50)).await;
            }
            if matches!(self.backend, Backend::Mysql) {
                while !mysql_drained(&mut connection).await? {
                    time::sleep(Duration::from_millis(50)).await;
                }
            }
            connection
                .close()
                .await
                .context("释放网关排空检查连接失败")?;
            anyhow::Ok(())
        })
        .await
        .context("排空网关数据库连接超时")??;
        *pool = None;
        Ok(())
    }

    /// 检查常驻监督任务是否已观察到失锁或结束。
    pub fn ensure_owned(&self) -> Result<()> {
        ensure!(
            !*self.owner.lost.borrow() && self.owner.lost.has_changed().is_ok(),
            "网关数据库运行权已丢失"
        );
        Ok(())
    }

    /// 挂起直到失去运行权或监督任务结束，此时返回错误。
    pub async fn wait_lost(&self) -> Result<()> {
        let mut lost = self.owner.lost.clone();
        let _ = lost.wait_for(|lost| *lost).await;
        anyhow::bail!("网关数据库运行权已丢失")
    }
}

impl Drop for GatewayDatabaseGuard {
    /// 取消监督任务，丢弃该任务独占的数据库连接并释放会话锁。
    fn drop(&mut self) {
        self.monitor.abort();
    }
}

impl GatewayOwner {
    /// 检查服务仍持有初始运行权。
    pub(in crate::database) async fn verify(
        &self,
        connection: &mut impl RuntimeConnection,
        backend: Backend,
    ) -> Result<()> {
        let verify = match backend {
            Backend::Postgres => POSTGRES_VERIFY,
            Backend::Mysql => MYSQL_VERIFY,
            Backend::Sqlite => anyhow::bail!("SQLite 使用数据卷网关锁"),
        };
        ensure!(
            connection.flag(verify, Some(self.marker)).await?,
            "网关数据库运行权已丢失"
        );
        Ok(())
    }

    /// 绑定一条物理连接，保证后续进程取得运行权前能检查本连接已经退出。
    pub(crate) async fn enter(
        &self,
        connection: &mut impl RuntimeConnection,
        backend: Backend,
    ) -> Result<()> {
        ensure!(!*self.lost.borrow(), "网关数据库运行权已丢失");
        match backend {
            Backend::Postgres => {
                // 连接销毁会一起释放排空锁，空闲业务连接由数据库按时回收。
                connection
                    .statement("SET idle_session_timeout='12s'")
                    .await?;
                connection
                    .statement("SET idle_in_transaction_session_timeout='8s'")
                    .await?;
                connection.statement("SET statement_timeout='8s'").await?;
                ensure!(
                    connection.flag(POSTGRES_RUNTIME, None).await?,
                    "网关正在检查旧会话"
                );
                self.verify(connection, backend).await?;
            }
            Backend::Mysql => {
                ensure!(
                    connection.flag(MYSQL_GATE, None).await?,
                    "网关正在检查旧会话"
                );
                self.verify(connection, backend).await?;
                let mut available = false;
                for slot in 0..MYSQL_SLOTS {
                    if connection.flag(MYSQL_RUNTIME, Some(slot)).await? {
                        available = true;
                        break;
                    }
                }
                ensure!(available, "MySQL 网关连接锁槽已满");
                ensure!(
                    connection.flag(MYSQL_UNGATE, None).await?,
                    "释放 MySQL 网关连接准入锁失败"
                );
            }
            Backend::Sqlite => anyhow::bail!("SQLite 使用数据卷网关锁"),
        }
        Ok(())
    }
}

/// 确认上一网关已排空，并留下本持锁会话的随机标识供业务连接核验。
async fn claim(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    marker: i64,
) -> Result<()> {
    // 先拿运行权锁。两个启动进程即使都处于业务连接尚未创建的窗口，也只有一个可继续。
    let owner = match backend {
        Backend::Postgres => POSTGRES_OWNER,
        Backend::Mysql => MYSQL_OWNER,
        Backend::Sqlite => anyhow::bail!("SQLite 使用数据卷网关锁"),
    };
    ensure!(connection.flag(owner, None).await?, "数据库已有运行网关");
    match backend {
        Backend::Postgres => {
            connection
                .statement("SET idle_session_timeout='12s'")
                .await?;
            ensure!(
                connection.flag(POSTGRES_DRAIN, None).await?,
                "上一网关的数据库连接尚未退出"
            );
            ensure!(
                connection.flag(POSTGRES_MARK, Some(marker)).await?,
                "无法标识网关数据库运行权"
            );
            ensure!(
                connection.flag(POSTGRES_UNGATE, None).await?,
                "释放 PostgreSQL 网关连接准入锁失败"
            );
        }
        Backend::Mysql => {
            connection.statement("SET SESSION wait_timeout=12").await?;
            ensure!(
                connection.flag(MYSQL_GATE, None).await?,
                "无法检查 MySQL 网关旧会话"
            );
            ensure!(
                mysql_drained(connection).await?,
                "上一网关的数据库连接尚未退出"
            );
            ensure!(
                connection.flag(MYSQL_MARK, Some(marker)).await?,
                "无法标识网关数据库运行权"
            );
            ensure!(
                connection.flag(MYSQL_UNGATE, None).await?,
                "释放 MySQL 网关连接准入锁失败"
            );
        }
        Backend::Sqlite => unreachable!("SQLite 在取得运行权前已拒绝"),
    }
    Ok(())
}

/// 在 MySQL 准入锁的保护下检查上一进程的全部网关连接槽位。
async fn mysql_drained(connection: &mut MaintenanceConnection) -> Result<bool> {
    Ok(connection.flag(MYSQL_DRAINED, Some(MYSQL_SLOTS)).await?)
}

/// 定期验证同一数据库会话仍持锁，任何一次失败都要求退出当前服务。
async fn monitor_owner(
    mut connection: MaintenanceConnection,
    backend: Backend,
    owner: GatewayOwner,
    status: watch::Sender<bool>,
) {
    loop {
        time::sleep(CHECK_INTERVAL).await;
        if !matches!(
            time::timeout(CHECK_TIMEOUT, owner.verify(&mut connection, backend)).await,
            Ok(Ok(()))
        ) {
            status.send_replace(true);
            break;
        }
    }
}
