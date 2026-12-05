//! 外部数据库的原生业务连接使用与现有仓储相同的准入约束。

use crate::{
    Backend, GatewayLease,
    database::{connection::RuntimeConnection, fence, gateway::sessions},
};
use anyhow::Result;

/// 在业务连接获准使用前确认数据库格式与运行租约
pub(super) async fn check(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
    lease: Option<&GatewayLease>,
) -> sqlx::Result<()> {
    enter(connection, backend, lease)
        .await
        .map_err(|error| sqlx::Error::Protocol(format!("{error:#}")))
}

async fn enter(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
    lease: Option<&GatewayLease>,
) -> Result<()> {
    fence::enter_runtime(connection, backend).await?;
    connection.verify_recovery_idle().await?;
    if let Some(lease) = lease {
        sessions::enter(connection, backend, lease).await?;
    }
    Ok(())
}
