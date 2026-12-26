//! 只在网关启动互斥区执行已发布格式的单向升级。

mod plans;
mod proxy_protocol;
mod routes;
mod server;
mod source;
mod sqlite;
mod v006;
mod v007;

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
// v0.0.4 已包含公网入口和 ACME 相关结构，但尚未包含连接活动日志表。
const V004_SIGNATURE: &str = "3S00IeSDBLtn6OW7W6qGMWCsyzCl83Ms8IyHH73kngg";
// v0.0.5 的结构没有新增表，但其格式签名已绑定发布版本，避免旧程序回接。
const V005_SIGNATURE: &str = "oPcOtnr9q2am90HKHlKskvw-P0VBMSRy49roSmtITH8";
// 版本别名用于保留发布记录。相同结构的版本共用一个迁移处理器，不能根据签名伪造具体来源版本。
const LEGACY_SOURCES: &[(&str, &str)] = &[
    ("v0.0.1", V001_SIGNATURE),
    ("v0.0.2", V002_SIGNATURE),
    ("v0.0.3", V003_SIGNATURE),
];
const LEGACY_SOURCE_LABEL: &str = "v0.0.1-v0.0.3";
const V004_SOURCES: &[(&str, &str)] = &[("v0.0.4", V004_SIGNATURE)];
const V004_SOURCE_LABEL: &str = "v0.0.4";
const V005_SOURCE_LABEL: &str = "v0.0.5";
const V005_SOURCES: &[(&str, &str)] = &[("v0.0.5", V005_SIGNATURE)];
// v0.0.6 的源签名在 v0.0.6 发布时由当前结构和版本号生成，升级时仅接受该签名。
const V006_SOURCE_LABEL: &str = "v0.0.6";
const V006_SIGNATURE: &str = "L0lylDjjosYJ4Egs6QQaSSfR-Q8XnmRts0pouXzUkDk";
const V006_SOURCES: &[(&str, &str)] = &[("v0.0.6", V006_SIGNATURE)];
// v0.0.7 已完成全部结构迁移，v0.0.8 只需在事务内切换格式签名。
const V007_SOURCE_LABEL: &str = "v0.0.7";
const V007_SIGNATURE: &str = "5_cOLacfewxNWiyx5jUY2blyb7dvejUl4JSErT480Ng";
const V007_SOURCES: &[(&str, &str)] = &[("v0.0.7", V007_SIGNATURE)];
// v0.0.8 与当前版本的表和索引定义相同，只需在事务内登记新的格式签名。
const V008_SOURCE_LABEL: &str = "v0.0.8";
const V008_SIGNATURE: &str = "3qkZ3bxIDJd1n0csG91xWt0eEe3VA9tNfuxOJVborzc";
const V008_SOURCES: &[(&str, &str)] = &[("v0.0.8", V008_SIGNATURE)];

#[derive(Clone, Copy)]
enum MigrationStep {
    LegacyToCurrent,
    V004ToCurrent,
    V005ToCurrent,
    V006ToCurrent,
    V007ToCurrent,
    V008ToCurrent,
}

struct MigrationPlan {
    label: &'static str,
    sources: &'static [(&'static str, &'static str)],
    step: MigrationStep,
}

// 每次改变持久化结构时新增一个计划和对应的执行分支，保留已发布计划以支持跨版本直升。
const MIGRATIONS: &[MigrationPlan] = &[
    MigrationPlan {
        label: LEGACY_SOURCE_LABEL,
        sources: LEGACY_SOURCES,
        step: MigrationStep::LegacyToCurrent,
    },
    MigrationPlan {
        label: V004_SOURCE_LABEL,
        sources: V004_SOURCES,
        step: MigrationStep::V004ToCurrent,
    },
    MigrationPlan {
        label: V005_SOURCE_LABEL,
        sources: V005_SOURCES,
        step: MigrationStep::V005ToCurrent,
    },
    MigrationPlan {
        label: V006_SOURCE_LABEL,
        sources: V006_SOURCES,
        step: MigrationStep::V006ToCurrent,
    },
    MigrationPlan {
        label: V007_SOURCE_LABEL,
        sources: V007_SOURCES,
        step: MigrationStep::V007ToCurrent,
    },
    MigrationPlan {
        label: V008_SOURCE_LABEL,
        sources: V008_SOURCES,
        step: MigrationStep::V008ToCurrent,
    },
];
/// 当前版本相对于已发布历史版本新增的全部表。安装时按 IF NOT EXISTS 重入创建。
const TARGET_NEW_TABLES: [&str; 13] = [
    "public_domain_certificate_history",
    "public_domain_acme_members",
    "public_domain_acme_logs",
    "acme_settings",
    "public_web_port_grants",
    "connection_activity",
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
];
/// v0.0.6 的正式结构尚未拆分独立证书资源，当前版本需要先创建证书资源表，
/// 再补建 DDNS、连接配额、凭据和原生故障转移等运行能力表。
pub(super) const V006_NEW_TABLES: [&str; 7] = [
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
];
/// v0.0.5 已有活动日志，证书资源和当前运行能力表仍需补建。
pub(super) const V005_NEW_TABLES: [&str; 7] = [
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
];
/// v0.0.4 还没有连接活动日志，其余新增表与 v0.0.5 相同。
pub(super) const V004_NEW_TABLES: [&str; 8] = [
    "connection_activity",
    "public_certificates",
    "public_certificate_domains",
    "public_certificate_history",
    "ddns_tasks",
    "native_route_connection_quota",
    "ddns_provider_credentials",
    "native_route_failover",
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
            let https_port = legacy_port()?;
            plans::run_legacy_to_current(
                connection,
                backend,
                https_port,
                ready,
                source_signature,
                source,
            )
            .await?
        }
        MigrationStep::V004ToCurrent => {
            plans::run_v004_to_current(connection, backend, ready, source_signature, source).await?
        }
        MigrationStep::V005ToCurrent => {
            plans::run_v005_to_current(connection, backend, ready, source_signature, source).await?
        }
        MigrationStep::V006ToCurrent => {
            v006::run(connection, backend, ready, source_signature, source).await?
        }
        MigrationStep::V007ToCurrent => {
            let mut transaction = connection.begin(false).await?;
            // v0.0.7 的格式登记已存在，但客户端和路由表仍需补齐当前字段。
            // 必须先完成字段迁移，再切换格式签名，避免新版本校验到半成品结构。
            v007::migrate(&mut transaction.session(), backend).await?;
            finish(
                &mut transaction.session(),
                backend,
                source_signature,
                MigrationStep::V007ToCurrent,
            )
            .await?;
            transaction
                .commit()
                .await
                .context("提交 v0.0.7 到 v0.0.8 升级失败")?;
        }
        MigrationStep::V008ToCurrent => {
            source::validate(
                &mut connection.session(),
                backend,
                ready == 0,
                MigrationStep::V008ToCurrent,
            )
            .await
            .with_context(|| format!("升级前校验 {source} 原库结构失败"))?;
            tracing::info!(source, "开始单向升级数据库格式签名");
            let mut transaction = connection.begin(false).await?;
            finish(
                &mut transaction.session(),
                backend,
                source_signature,
                MigrationStep::V008ToCurrent,
            )
            .await?;
            transaction
                .commit()
                .await
                .context("提交 v0.0.8 到 v0.0.9 升级失败")?;
        }
    }
    ensure!(
        format::inspect(connection, backend).await? == Some(true),
        "升级后数据库格式未就绪"
    );
    tracing::info!("数据库单向升级完成，请保持使用新版本");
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
        if TARGET_NEW_TABLES.contains(&table) {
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
    step: MigrationStep,
) -> Result<()> {
    session.verify_recovery_idle().await?;
    if matches!(step, MigrationStep::LegacyToCurrent) {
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
    }
    if matches!(
        step,
        MigrationStep::LegacyToCurrent
            | MigrationStep::V004ToCurrent
            | MigrationStep::V005ToCurrent
            | MigrationStep::V006ToCurrent
    ) {
        v006::migrate_certificate_resources(session).await?;
    }
    // v0.0.7 及之后版本已经包含当前结构，较早历史版本必须经过结构扩展。
    if !matches!(
        step,
        MigrationStep::V007ToCurrent | MigrationStep::V008ToCurrent
    ) {
        v007::migrate(session, backend).await?;
    }
    // 结构版本早于 v0.0.7 时需要补建表和索引。v0.0.8 与当前结构相同，
    // 必须跳过 DDL，保证 MySQL 的签名切换仍在同一事务内完成。
    if !matches!(step, MigrationStep::V008ToCurrent) {
        install_new(session, backend).await?;
    }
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
        Backend::Mysql
            if matches!(
                step,
                MigrationStep::V007ToCurrent | MigrationStep::V008ToCurrent
            ) =>
        {
            (
                "UPDATE tunnel_schema SET signature=?,ready=1 WHERE id=1 AND signature=? AND ready=1",
                source_signature,
            )
        }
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
mod tests;
