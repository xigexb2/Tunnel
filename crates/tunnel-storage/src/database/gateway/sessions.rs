//! 将代次变更与已进入业务执行的数据库会话互斥

use super::{GatewayLease, active_condition};
use crate::{Backend, database::connection::RuntimeConnection, repository::EXTERNAL_CONNECTIONS};
use anyhow::{Context, Result, ensure};

const PG_EXCLUSIVE: &str =
    "SELECT CASE WHEN pg_try_advisory_xact_lock(1414876750,3) THEN 1::bigint ELSE 0::bigint END";
const PG_SHARED: &str =
    "SELECT CASE WHEN pg_try_advisory_lock_shared(1414876750,3) THEN 1::bigint ELSE 0::bigint END";
const MYSQL_GATE: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:ha:g:',MD5(DATABASE())),0) AS SIGNED)";
const MYSQL_GATE_ADMISSION: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:ha:g:',MD5(DATABASE())),1) AS SIGNED)";
const MYSQL_RELEASE: &str =
    "SELECT CAST(RELEASE_LOCK(CONCAT('xigexb-tunnel:ha:g:',MD5(DATABASE()))) AS SIGNED)";
const MYSQL_FREE: &str = "SELECT CAST(IS_FREE_LOCK(\
    CONCAT('xigexb-tunnel:ha:',MD5(DATABASE()),':',?)) AS SIGNED)";
const MYSQL_SLOT: &str = "SELECT CAST(GET_LOCK(\
    CONCAT('xigexb-tunnel:ha:',MD5(DATABASE()),':',?),0) AS SIGNED)";
// 留出已经关闭但服务器尚未回收的会话槽位
const MYSQL_SLOTS: i64 = 2 * EXTERNAL_CONNECTIONS as i64;

/// 按当前锁和租约条件检查候选是否可接管数据库业务
pub(super) async fn can_take_over(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
) -> Result<bool> {
    match backend {
        Backend::Postgres => Ok(connection.flag(PG_EXCLUSIVE, None).await?),
        Backend::Mysql => {
            if !connection.flag(MYSQL_GATE, None).await? {
                return Ok(false);
            }
            for slot in 0..MYSQL_SLOTS {
                if !connection.flag(MYSQL_FREE, Some(slot)).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Backend::Sqlite => Ok(false),
    }
}

/// 在会话准入时绑定选举租约，拒绝失效或已被替换的运行实例
pub(crate) async fn enter(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
    lease: &GatewayLease,
) -> Result<()> {
    match backend {
        Backend::Postgres => {
            // 分区或旧进程暂停时，由数据库回收闲置连接与闲置事务
            for statement in [
                "SET idle_session_timeout='12s'",
                "SET idle_in_transaction_session_timeout='8s'",
                "SET statement_timeout='8s'",
            ] {
                connection.statement(statement).await?;
            }
            ensure!(
                connection.flag(PG_SHARED, None).await?,
                "网关正在切换运行代次"
            );
            check_lease(connection, backend, lease).await
        }
        Backend::Mysql => {
            // 业务连接可以短暂排队，接管探测仍立即返回。取得锁后再校验代次。
            ensure!(
                connection.flag(MYSQL_GATE_ADMISSION, None).await?,
                "网关正在切换运行代次"
            );
            check_lease(connection, backend, lease).await?;
            for slot in 0..MYSQL_SLOTS {
                if connection.flag(MYSQL_SLOT, Some(slot)).await? {
                    ensure!(
                        connection.flag(MYSQL_RELEASE, None).await?,
                        "释放网关会话准入锁失败"
                    );
                    return Ok(());
                }
            }
            anyhow::bail!("网关业务会话槽位已满");
        }
        Backend::Sqlite => anyhow::bail!("SQLite 不支持共享网关租约"),
    }
}

async fn check_lease(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
    lease: &GatewayLease,
) -> Result<()> {
    let condition = active_condition(backend);
    let sql = format!("SELECT generation FROM gateway_runtime_lease WHERE {condition}");
    let active = connection
        .active_lease(&sql, &lease.instance_id, lease.generation)
        .await
        .context("校验网关会话租约失败")?;
    ensure!(active, "网关运行代次已失效");
    Ok(())
}
