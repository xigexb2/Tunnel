//! 历史数据库迁移计划的执行器。

use super::{Backend, MaintenanceConnection, MigrationStep, routes, server, source, sqlite};
use anyhow::{Context, Result};

pub(super) async fn run_v004_to_current(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    ready: i64,
    source_signature: &str,
    source: &'static str,
) -> Result<()> {
    run_schema_step(
        connection,
        backend,
        ready,
        source_signature,
        source,
        MigrationStep::V004ToCurrent,
        "开始单向升级数据库",
    )
    .await
}

pub(super) async fn run_v005_to_current(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    ready: i64,
    source_signature: &str,
    source: &'static str,
) -> Result<()> {
    run_schema_step(
        connection,
        backend,
        ready,
        source_signature,
        source,
        MigrationStep::V005ToCurrent,
        "开始单向升级数据库格式签名",
    )
    .await
}

pub(super) async fn run_legacy_to_current(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    https_port: Option<u16>,
    ready: i64,
    source_signature: &str,
    source: &'static str,
) -> Result<()> {
    let session = &mut connection.session();
    source::validate(session, backend, ready == 0, MigrationStep::LegacyToCurrent)
        .await
        .with_context(|| format!("升级前校验 {source} 原库结构失败"))?;
    routes::migrate(session, backend, https_port, true)
        .await
        .context("升级前校验公网路由失败")?;
    tracing::info!(resume = ready == 0, source, "开始单向升级数据库");
    run_driver(
        connection,
        backend,
        source_signature,
        MigrationStep::LegacyToCurrent,
    )
    .await
}

async fn run_schema_step(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    ready: i64,
    source_signature: &str,
    source: &'static str,
    step: MigrationStep,
    message: &'static str,
) -> Result<()> {
    let session = &mut connection.session();
    source::validate(session, backend, ready == 0, step)
        .await
        .with_context(|| format!("升级前校验 {source} 原库结构失败"))?;
    tracing::info!(resume = ready == 0, source, "{message}");
    run_driver(connection, backend, source_signature, step).await
}

async fn run_driver(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    source_signature: &str,
    step: MigrationStep,
) -> Result<()> {
    match backend {
        Backend::Sqlite => sqlite::run(connection, source_signature, step).await,
        Backend::Mysql | Backend::Postgres => {
            server::run(connection, backend, source_signature, step).await
        }
    }
}
