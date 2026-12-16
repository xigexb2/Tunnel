//! 只在网关启动互斥区执行已发布格式的单向升级。

mod routes;
mod server;
mod source;
mod sqlite;

use super::{
    catalog::{Catalog, table_definition},
    connection::{MaintenanceConnection, MaintenanceSession, RuntimeConnection},
    format, indexes,
};
use crate::Backend;
use anyhow::{Context, Result, ensure};
use std::sync::{LazyLock, OnceLock};

// 取自 v0.0.3 正式标签的完整表、索引与格式登记定义，三种方言共用。
const V003_SIGNATURE: &str = "CX36aDVTXlnEL70pGRHeLtSOVRG5CohWV58WYrHBSQg";
const NEW_TABLES: [&str; 6] = [
    "public_domain_certificate_history",
    "public_domain_acme_members",
    "public_domain_acme_logs",
    "acme_settings",
    "public_web_port_grants",
    "connection_activity",
];

// MySQL 的 DDL 会隐式提交。中间签名同时绑定原格式和目标格式，旧版无法重新接管。
static MYSQL_PENDING: LazyLock<String> = LazyLock::new(|| {
    let input = format!(
        "mysql-upgrade:{V003_SIGNATURE}:{}",
        format::cold_signature()
    );
    tunnel_pki::fingerprint(input.as_bytes())
});
static GATEWAY: OnceLock<Option<u16>> = OnceLock::new();

/// 正常启动网关时登记一次旧版 HTTPS 透传端口。管理命令不调用此入口。
pub fn enable_gateway_upgrade(legacy_https_port: Option<u16>) {
    let _ = GATEWAY.set(legacy_https_port);
}

pub(super) fn supported(backend: Backend, signature: &str, ready: i64) -> bool {
    (signature == V003_SIGNATURE && ready == 1)
        || (matches!(backend, Backend::Mysql) && ready == 0 && signature == MYSQL_PENDING.as_str())
}

fn legacy_port() -> Result<Option<u16>> {
    GATEWAY
        .get()
        .copied()
        .context("旧版数据库须先正常启动服务完成升级")
}

/// 同一启动连接已取得数据库排他锁。任何写入前复核恢复状态、源格式和业务路由。
pub(super) async fn run(connection: &mut MaintenanceConnection, backend: Backend) -> Result<()> {
    let https_port = legacy_port()?;
    let session = &mut connection.session();
    session.verify_recovery_idle().await?;
    let (signature, ready) = session
        .schema_format()
        .await?
        .context("升级前缺少数据库格式登记")?;
    ensure!(
        supported(backend, &signature, ready),
        "源数据库格式已变化，停止升级"
    );
    source::validate(session, backend, ready == 0)
        .await
        .context("升级前校验 v0.0.3 原库结构失败")?;
    routes::migrate(session, backend, https_port, true)
        .await
        .context("升级前校验公网路由失败")?;

    tracing::info!(resume = ready == 0, "开始从 v0.0.3 单向升级数据库");
    match backend {
        Backend::Sqlite => sqlite::run(connection).await?,
        Backend::Mysql | Backend::Postgres => server::run(connection, backend).await?,
    }
    ensure!(
        format::inspect(connection, backend).await? == Some(true),
        "升级后数据库格式未就绪"
    );
    tracing::info!("数据库单向升级完成，请保持使用新版本");
    Ok(())
}

/// 先将原库切换到不可运行业务的中间态。重启后只允许继续同一目标的升级。
async fn mark_mysql(session: &mut MaintenanceSession<'_>) -> Result<()> {
    let state = session.schema_format().await?;
    if matches!(state, Some((signature, 0)) if signature == MYSQL_PENDING.as_str()) {
        return Ok(());
    }
    let changed = session
        .execute(
            "UPDATE tunnel_schema SET signature=?,ready=0 WHERE id=1 AND signature=? AND ready=1",
            &[MYSQL_PENDING.as_str().into(), V003_SIGNATURE.into()],
        )
        .await?;
    ensure!(changed == 1, "标记 MySQL 升级时数据库格式已变化");
    Ok(())
}

/// 仅创建目标新增表。旧表缺失必须在升级前报错，不能补一个空表掩盖数据缺失。
async fn install_new(session: &mut MaintenanceSession<'_>, backend: Backend) -> Result<()> {
    for statement in format::tables() {
        let (table, _) = table_definition(statement)?;
        if NEW_TABLES.contains(&table) {
            session
                .statement(&format::dialect_ddl(backend, statement))
                .await
                .with_context(|| format!("升级创建表 {table} 失败"))?;
        }
    }
    for statement in format::index_statements() {
        indexes::install(session, backend, statement).await?;
    }
    Ok(())
}

/// 路由、已启用的单域名签发策略与完成标志共同提交，不留下部分转换的业务数据。
async fn finish(session: &mut MaintenanceSession<'_>, backend: Backend) -> Result<()> {
    session.verify_recovery_idle().await?;
    routes::migrate(session, backend, legacy_port()?, false).await?;
    session
        .execute(
            "INSERT INTO public_domain_acme_members(host,owner,policy_host)
         SELECT host,owner,host FROM public_domain_acme_policies WHERE enabled=1",
            &[],
        )
        .await
        .context("回填旧域名签发策略成员失败")?;
    let catalog = Catalog::read(session, backend).await?;
    catalog.validate(format::DDL, true)?;
    format::validate_catalog(session, backend, &catalog, true).await?;
    let (sql, expected) = match backend {
        Backend::Postgres => (
            "UPDATE tunnel_schema SET signature=$1,ready=1 WHERE id=1 AND signature=$2 AND ready=1",
            V003_SIGNATURE,
        ),
        Backend::Sqlite => (
            "UPDATE tunnel_schema SET signature=?,ready=1 WHERE id=1 AND signature=? AND ready=1",
            V003_SIGNATURE,
        ),
        Backend::Mysql => (
            "UPDATE tunnel_schema SET signature=?,ready=1 WHERE id=1 AND signature=? AND ready=0",
            MYSQL_PENDING.as_str(),
        ),
    };
    let changed = session
        .execute(sql, &[format::cold_signature().into(), expected.into()])
        .await?;
    ensure!(changed == 1, "升级完成时数据库格式登记已被改动");
    Ok(())
}
