//! 外部数据库的原生业务连接使用与现有仓储相同的准入约束。

use crate::{
    Backend,
    database::{connection::RuntimeConnection, fence, gateway_owner::GatewayOwner},
};
use anyhow::Result;

/// 在业务连接获准使用前确认数据库格式、维护状态与网关运行权。
pub(super) async fn check(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
    owner: Option<&GatewayOwner>,
) -> sqlx::Result<()> {
    enter(connection, backend, owner)
        .await
        .map_err(|error| sqlx::Error::Protocol(format!("{error:#}")))
}

/// 先落实维护栅栏，再为网关连接保留当前运行权的会话槽。
async fn enter(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
    owner: Option<&GatewayOwner>,
) -> Result<()> {
    fence::enter_runtime(connection, backend).await?;
    connection.verify_recovery_idle().await?;
    if let Some(owner) = owner {
        owner.enter(connection, backend).await?;
    }
    Ok(())
}
