//! 只在网关启动互斥区执行已发布格式的单向升级。

mod routes;
mod server;
mod source;
mod sqlite;

use super::{
    catalog::{Catalog, table_definition},
    connection::{Bind, MaintenanceConnection, MaintenanceSession, RuntimeConnection},
    format, indexes,
};
use crate::Backend;
use anyhow::{Context, Result, ensure};
use std::sync::OnceLock;

// v0.0.1、v0.0.2 和 v0.0.3 的数据库定义完全相同，三版共用此源格式签名。
// 后续版本如果改变持久化结构，必须将正式发布前的签名和对应迁移步骤追加到注册表。
const V001_SIGNATURE: &str = "CX36aDVTXlnEL70pGRHeLtSOVRG5CohWV58WYrHBSQg";
const V002_SIGNATURE: &str = V001_SIGNATURE;
const V003_SIGNATURE: &str = V001_SIGNATURE;
// 版本别名用于保留发布记录。相同结构的版本共用一个迁移处理器，不能根据签名伪造具体来源版本。
const LEGACY_SOURCES: &[(&str, &str)] = &[
    ("v0.0.1", V001_SIGNATURE),
    ("v0.0.2", V002_SIGNATURE),
    ("v0.0.3", V003_SIGNATURE),
];
const LEGACY_SOURCE_LABEL: &str = "v0.0.1-v0.0.3";

#[derive(Clone, Copy)]
enum MigrationStep {
    LegacyToCurrent,
}

struct MigrationPlan {
    label: &'static str,
    sources: &'static [(&'static str, &'static str)],
    step: MigrationStep,
}

// 每次改变持久化结构时新增一个计划和对应的执行分支，保留已发布计划以支持跨版本直升。
const MIGRATIONS: &[MigrationPlan] = &[MigrationPlan {
    label: LEGACY_SOURCE_LABEL,
    sources: LEGACY_SOURCES,
    step: MigrationStep::LegacyToCurrent,
}];
const NEW_TABLES: [&str; 6] = [
    "public_domain_certificate_history",
    "public_domain_acme_members",
    "public_domain_acme_logs",
    "acme_settings",
    "public_web_port_grants",
    "connection_activity",
];

static GATEWAY: OnceLock<Option<u16>> = OnceLock::new();

/// 正常启动网关时登记一次旧版 HTTPS 透传端口。管理命令不调用此入口。
pub fn enable_gateway_upgrade(legacy_https_port: Option<u16>) {
    let _ = GATEWAY.set(legacy_https_port);
}

pub(super) fn supported(backend: Backend, signature: &str, ready: i64) -> bool {
    (migration_for(signature).is_some() && ready == 1)
        || (matches!(backend, Backend::Mysql)
            && ready == 0
            && pending_migration(signature).is_some())
}

/// 返回源格式所属的正式版本，供日志和后续迁移节点复用。
fn legacy_source(signature: &str) -> Option<&'static str> {
    migration_for(signature).map(|plan| plan.label)
}

fn migration_for(signature: &str) -> Option<&'static MigrationPlan> {
    MIGRATIONS
        .iter()
        .find(|plan| plan.sources.iter().any(|(_, source)| *source == signature))
}

fn migration_for_state(
    backend: Backend,
    signature: &str,
    ready: i64,
) -> Option<&'static MigrationPlan> {
    migration_for(signature).or_else(|| {
        (matches!(backend, Backend::Mysql) && ready == 0)
            .then(|| pending_migration(signature))
            .flatten()
    })
}

/// 按待续升签名绑定原始迁移计划，避免依赖注册表顺序或固定下标。
fn pending_migration(signature: &str) -> Option<&'static MigrationPlan> {
    MIGRATIONS.iter().find(|plan| {
        plan.sources
            .iter()
            .any(|(_, source)| mysql_pending_signature(source) == signature)
    })
}

/// 从 MySQL 断点标记恢复原始格式签名，确保完成校验仍绑定实际来源。
fn pending_source_signature(signature: &str) -> Option<&'static str> {
    MIGRATIONS.iter().find_map(|plan| {
        plan.sources.iter().find_map(|(_, source)| {
            (mysql_pending_signature(source) == signature).then_some(*source)
        })
    })
}

/// 由源格式和当前目标格式生成 MySQL 断点标记，避免旧程序重新接管中间态。
fn mysql_pending_signature(source_signature: &str) -> String {
    let input = format!(
        "mysql-upgrade:{source_signature}:{}",
        format::cold_signature()
    );
    tunnel_pki::fingerprint(input.as_bytes())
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
    let plan =
        migration_for_state(backend, &signature, ready).context("没有匹配的数据库迁移计划")?;
    let source_signature = if ready == 0 {
        pending_source_signature(&signature).context("MySQL 断点状态缺少原始格式签名")?
    } else {
        signature.as_str()
    };
    let source = legacy_source(&signature).unwrap_or(plan.label);
    match plan.step {
        MigrationStep::LegacyToCurrent => {
            run_legacy_to_current(
                connection,
                backend,
                https_port,
                ready,
                source_signature,
                source,
            )
            .await?
        }
    }
    ensure!(
        format::inspect(connection, backend).await? == Some(true),
        "升级后数据库格式未就绪"
    );
    tracing::info!("数据库单向升级完成，请保持使用新版本");
    Ok(())
}

async fn run_legacy_to_current(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    https_port: Option<u16>,
    ready: i64,
    source_signature: &str,
    source: &'static str,
) -> Result<()> {
    let session = &mut connection.session();
    source::validate(session, backend, ready == 0)
        .await
        .with_context(|| format!("升级前校验 {source} 原库结构失败"))?;
    routes::migrate(session, backend, https_port, true)
        .await
        .context("升级前校验公网路由失败")?;

    tracing::info!(resume = ready == 0, source, "开始单向升级数据库");
    match backend {
        Backend::Sqlite => sqlite::run(connection, source_signature).await?,
        Backend::Mysql | Backend::Postgres => {
            server::run(connection, backend, source_signature).await?
        }
    }
    Ok(())
}

/// 先将原库切换到不可运行业务的中间态。重启后只允许继续同一目标的升级。
async fn mark_mysql(session: &mut MaintenanceSession<'_>, source_signature: &str) -> Result<()> {
    let pending = mysql_pending_signature(source_signature);
    let state = session.schema_format().await?;
    if matches!(state, Some((signature, 0)) if signature == pending) {
        return Ok(());
    }
    let changed = session
        .execute(
            "UPDATE tunnel_schema SET signature=?,ready=0 WHERE id=1 AND signature=? AND ready=1",
            &[
                Bind::Text(Some(&pending)),
                Bind::Text(Some(source_signature)),
            ],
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
async fn finish(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    source_signature: &str,
) -> Result<()> {
    session.verify_recovery_idle().await?;
    routes::migrate(session, backend, legacy_port()?, false).await?;
    session
        .execute(
            "INSERT INTO public_domain_acme_members(host,owner,policy_host)
         SELECT p.host,p.owner,p.host FROM public_domain_acme_policies p
         WHERE p.enabled=1 AND NOT EXISTS(
             SELECT 1 FROM public_domain_acme_members m WHERE m.host=p.host
         )",
            &[],
        )
        .await
        .context("回填旧域名签发策略成员失败")?;
    let catalog = Catalog::read(session, backend).await?;
    catalog.validate(format::DDL, true)?;
    format::validate_catalog(session, backend, &catalog, true).await?;
    let pending = mysql_pending_signature(source_signature);
    let (sql, expected) = match backend {
        Backend::Postgres => (
            "UPDATE tunnel_schema SET signature=$1,ready=1 WHERE id=1 AND signature=$2 AND ready=1",
            source_signature,
        ),
        Backend::Sqlite => (
            "UPDATE tunnel_schema SET signature=?,ready=1 WHERE id=1 AND signature=? AND ready=1",
            source_signature,
        ),
        Backend::Mysql => (
            "UPDATE tunnel_schema SET signature=?,ready=1 WHERE id=1 AND signature=? AND ready=0",
            pending.as_str(),
        ),
    };
    let changed = session
        .execute(
            sql,
            &[
                Bind::Text(Some(format::cold_signature())),
                Bind::Text(Some(expected)),
            ],
        )
        .await?;
    ensure!(changed == 1, "升级完成时数据库格式登记已被改动");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Backend, LEGACY_SOURCE_LABEL, LEGACY_SOURCES, V001_SIGNATURE, format, legacy_source,
        migration_for, migration_for_state, mysql_pending_signature, pending_migration,
        pending_source_signature, supported,
    };

    #[test]
    fn all_supported_legacy_aliases_use_the_same_migration() {
        for (_, signature) in LEGACY_SOURCES {
            assert_eq!(legacy_source(signature), Some(LEGACY_SOURCE_LABEL));
            assert!(migration_for(signature).is_some());
        }
    }

    #[test]
    fn unknown_database_signature_is_rejected() {
        assert_eq!(legacy_source("unknown-format"), None);
        assert!(!supported(Backend::Sqlite, V001_SIGNATURE, 0));
        assert!(!supported(Backend::Postgres, V001_SIGNATURE, 0));
    }

    #[test]
    fn current_format_is_not_an_upgrade_source() {
        assert_eq!(legacy_source(format::cold_signature()), None);
        for backend in [Backend::Sqlite, Backend::Postgres, Backend::Mysql] {
            assert!(!supported(backend, format::cold_signature(), 1));
            assert!(!supported(backend, format::cold_signature(), 0));
        }
    }

    #[test]
    fn mysql_pending_state_resumes_the_same_migration() {
        let pending = mysql_pending_signature(V001_SIGNATURE);
        let plan = migration_for_state(Backend::Mysql, &pending, 0)
            .expect("MySQL 待续升状态必须绑定已登记迁移计划");
        assert_eq!(plan.label, LEGACY_SOURCE_LABEL);
        assert!(matches!(plan.step, super::MigrationStep::LegacyToCurrent));
        assert_eq!(pending_source_signature(&pending), Some(V001_SIGNATURE));
        assert!(migration_for_state(Backend::Sqlite, &pending, 0).is_none());
    }

    #[test]
    fn mysql_pending_state_requires_the_original_source_plan() {
        let pending = mysql_pending_signature(V001_SIGNATURE);
        assert_eq!(
            pending_migration(&pending).map(|plan| plan.label),
            Some(LEGACY_SOURCE_LABEL)
        );
    }
}
