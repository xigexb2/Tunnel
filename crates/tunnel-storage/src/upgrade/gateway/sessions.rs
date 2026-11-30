//! 将代次变更与已进入业务执行的数据库会话互斥

use super::{GatewayLease, RUNTIME_CONNECTIONS, active_condition};
use crate::Backend;
use anyhow::{Context, Result, ensure};
use sqlx::AnyConnection;

const PG_EXCLUSIVE: &str =
    "SELECT CASE WHEN pg_try_advisory_xact_lock(1414876750,3) THEN 1::bigint ELSE 0::bigint END";
const PG_SHARED: &str =
    "SELECT CASE WHEN pg_try_advisory_lock_shared(1414876750,3) THEN 1::bigint ELSE 0::bigint END";
const MYSQL_GATE: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:ha:g:',MD5(DATABASE())),0) AS SIGNED)";
const MYSQL_RELEASE: &str =
    "SELECT CAST(RELEASE_LOCK(CONCAT('xigexb-tunnel:ha:g:',MD5(DATABASE()))) AS SIGNED)";
const MYSQL_FREE: &str = "SELECT CAST(IS_FREE_LOCK(\
    CONCAT('xigexb-tunnel:ha:',MD5(DATABASE()),':',?)) AS SIGNED)";
const MYSQL_SLOT: &str = "SELECT CAST(GET_LOCK(\
    CONCAT('xigexb-tunnel:ha:',MD5(DATABASE()),':',?),0) AS SIGNED)";
// 留出已经关闭但服务器尚未回收的会话槽位
const MYSQL_SLOTS: i64 = 2 * RUNTIME_CONNECTIONS as i64;

pub(super) async fn can_take_over(
    connection: &mut AnyConnection,
    backend: Backend,
) -> Result<bool> {
    match backend {
        Backend::Postgres => flag(connection, PG_EXCLUSIVE).await,
        Backend::Mysql => {
            if !flag(connection, MYSQL_GATE).await? {
                return Ok(false);
            }
            for slot in 0..MYSQL_SLOTS {
                if !slot_flag(connection, MYSQL_FREE, slot).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Backend::Sqlite => Ok(false),
    }
}

pub(super) async fn enter(
    connection: &mut AnyConnection,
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
                sqlx::query(statement).execute(&mut *connection).await?;
            }
            ensure!(flag(connection, PG_SHARED).await?, "网关正在切换运行代次");
            check_lease(connection, backend, lease).await
        }
        Backend::Mysql => {
            sqlx::query("SET SESSION innodb_lock_wait_timeout=8")
                .execute(&mut *connection)
                .await?;
            ensure!(flag(connection, MYSQL_GATE).await?, "网关正在切换运行代次");
            check_lease(connection, backend, lease).await?;
            for slot in 0..MYSQL_SLOTS {
                if slot_flag(connection, MYSQL_SLOT, slot).await? {
                    ensure!(
                        flag(connection, MYSQL_RELEASE).await?,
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
    connection: &mut AnyConnection,
    backend: Backend,
    lease: &GatewayLease,
) -> Result<()> {
    let condition = active_condition(backend);
    let sql = format!("SELECT generation FROM gateway_runtime_lease WHERE {condition}");
    let active = sqlx::query_scalar::<_, i64>(&sql)
        .bind(&lease.instance_id)
        .bind(lease.generation)
        .fetch_optional(connection)
        .await
        .context("校验网关会话租约失败")?;
    ensure!(active.is_some(), "网关运行代次已失效");
    Ok(())
}

async fn flag(connection: &mut AnyConnection, sql: &str) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, Option<i64>>(sql)
        .fetch_one(connection)
        .await?
        == Some(1))
}

async fn slot_flag(connection: &mut AnyConnection, sql: &str, slot: i64) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, Option<i64>>(sql)
        .bind(slot)
        .fetch_one(connection)
        .await?
        == Some(1))
}
