//! 版本台账在首个 DDL 前提交待迁移记录，进程重启时按实际结构重放。

use super::{
    audit_width,
    catalog::{Catalog, table_definition},
    gateway, indexes, native_ports,
};
use crate::{
    Backend, bandwidth, device_rotation, gateway_rotation, history, managed_bootstrap,
    mappings::route_quota, material_rotation, native_backends, notifications, private_access,
    protocol_catalog, public_ingress, resources, row, schema, visitor_operations,
};
use anyhow::{Context, Result, ensure};
use sqlx::{AnyConnection, Connection, Row};
use std::{borrow::Cow, collections::BTreeSet};

const LEDGER_TABLE: &str = "tunnel_schema_versions";
const LEDGER_DDL: &str = "CREATE TABLE IF NOT EXISTS tunnel_schema_versions (\
    version BIGINT PRIMARY KEY, checksum VARCHAR(64) NOT NULL, started_at BIGINT NOT NULL, \
    applied_at BIGINT NOT NULL DEFAULT 0)";
const LEDGER_ROWS: &str = "SELECT version,checksum,started_at,applied_at FROM tunnel_schema_versions ORDER BY version DESC LIMIT 1024";

// 已发布步骤内容参与持久校验，后续结构变化应在末尾新增步骤。
const V1: &[&str] = &[
    schema::SCHEMA,
    bandwidth::SCHEMA,
    native_backends::SCHEMA,
    device_rotation::SCHEMA,
    gateway_rotation::GATEWAY_ROTATION_SCHEMA,
    history::HISTORY_SCHEMA,
    history::FLOW_JOURNAL_SCHEMA,
    resources::RESOURCE_SCHEMA,
    visitor_operations::VISITOR_SCHEMA,
    private_access::PRIVATE_SCHEMA,
    protocol_catalog::SCHEMA,
    public_ingress::PUBLIC_SCHEMA,
    notifications::SCHEMA,
];
const V2: &[&str] = &[managed_bootstrap::SCHEMA];
const V3: &[&str] = &[gateway::SCHEMA];
const V4: &[&str] = &[material_rotation::SCHEMA];
const V5: &[&str] = &[private_access::grants::SCHEMA];
const V6: &[&str] = &[route_quota::SCHEMA];
const V7: &[&str] = &[super::transfer::SCHEMA];
const V8: &[&str] = &[crate::projects::SCHEMA];
const V9: &[&str] = &[audit_width::DDL];
const V10: &[&str] = &[
    crate::mappings::lifecycle::SCHEMA,
    crate::mappings::relay_protocol::SCHEMA,
    crate::native_backends::HEALTH_SCHEMA,
];
const V11: &[&str] = crate::ssh_grants::SCHEMA;
const V12: &[&str] = &[crate::mappings::ownership::SCHEMA];
const V13: &[&str] = &[crate::mappings::relay_compression::SCHEMA];
const V14: &[&str] = crate::accounts::access::SCHEMA;
const V15: &[&str] = &[crate::visitor_operations::managed::SCHEMA];
const V16: &[&str] = &[crate::device_extensions::SCHEMA];
const V17: &[&str] = &[
    crate::configuration_history::SCHEMA,
    crate::visitor_operations::audit::SCHEMA,
    crate::device_logs::SCHEMA,
    indexes::HISTORY,
];
const V18: &[&str] = &[native_ports::DDL, crate::mappings::native_ports::SCHEMA];
const V19: &[&str] = &[crate::visitor_operations::xtcp_retry::SCHEMA];
const STEPS: &[&[&str]] = &[
    V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19,
];
const TARGET: usize = STEPS.len();

#[derive(Default)]
pub(super) struct Version {
    applied: usize,
    pending: bool,
    has_ledger: bool,
}

impl Version {
    pub(super) fn complete(&self) -> bool {
        self.applied == TARGET && !self.pending
    }
}

pub(super) async fn inspect(connection: &mut AnyConnection, backend: Backend) -> Result<Version> {
    let catalog = Catalog::read(connection, backend).await?;
    let version = if catalog.contains(LEDGER_TABLE) {
        catalog.validate(LEDGER_DDL, true)?;
        read_version(connection).await?
    } else {
        Version::default()
    };
    if !version.has_ledger || (!version.pending && version.applied == 0) {
        validate_legacy(&catalog)?;
    }
    for (index, step) in STEPS.iter().enumerate() {
        for ddl in tables(step) {
            if table_definition(ddl)?.0 == audit_width::TABLE {
                // 审计表只有一个当前结构，由台账状态选出 V1、V9 或可续跑的过渡状态
                continue;
            }
            catalog.validate(ddl, index < version.applied)?;
        }
        if index < version.applied {
            for ddl in index_statements(step) {
                indexes::validate(connection, backend, ddl).await?;
            }
        }
    }
    if version.applied >= audit_width::VERSION {
        catalog.validate(audit_width::DDL, true)?;
    } else if version.pending && version.applied + 1 == audit_width::VERSION {
        audit_width::validate_pending(&catalog)?;
    } else {
        catalog.validate(audit_width::legacy_ddl()?, version.applied > 0)?;
    }
    native_ports::inspect(
        connection,
        backend,
        &catalog,
        version.applied,
        version.pending,
    )
    .await?;
    Ok(version)
}

pub(super) async fn require_current(connection: &mut AnyConnection) -> Result<()> {
    ensure!(
        read_version(connection).await?.complete(),
        "数据库升级尚未完成，拒绝开放业务连接"
    );
    Ok(())
}

pub(super) async fn upgrade(
    connection: &mut AnyConnection,
    backend: Backend,
    version: Version,
) -> Result<()> {
    tracing::info!(
        source_version = version.applied,
        target_version = TARGET,
        "开始数据库升级"
    );
    if !version.has_ledger {
        sqlx::query(&dialect_ddl(backend, LEDGER_DDL))
            .execute(&mut *connection)
            .await
            .context("创建数据库版本台账失败")?;
    }
    for (index, step) in STEPS.iter().enumerate().skip(version.applied) {
        let number = (index + 1) as i64;
        tracing::info!(step = number, target_version = TARGET, "执行数据库升级步骤");
        if !(version.pending && index == version.applied) {
            start_step(connection, backend, number, step).await?;
        }
        if matches!(backend, Backend::Mysql) {
            // MySQL 会隐式提交 DDL。逐表核对真实结构后才将台账标为完成。
            run_step(connection, backend, number, step).await?;
        } else if matches!(backend, Backend::Sqlite) && number == native_ports::SQL_VERSION {
            native_ports::sqlite_foreign_keys(connection, false).await?;
            let result = run_transactional_step(connection, backend, number, step).await;
            native_ports::sqlite_foreign_keys(connection, true).await?;
            result?;
        } else {
            run_transactional_step(connection, backend, number, step).await?;
        }
        tracing::info!(step = number, "数据库升级步骤已通过结构校验");
    }
    tracing::info!(target_version = TARGET, "数据库升级完成");
    Ok(())
}

async fn run_transactional_step(
    connection: &mut AnyConnection,
    backend: Backend,
    number: i64,
    step: &[&str],
) -> Result<()> {
    let mut transaction = connection.begin().await?;
    if let Err(error) = run_step(&mut transaction, backend, number, step).await {
        transaction
            .rollback()
            .await
            .context("回滚数据库升级步骤失败")?;
        return Err(error);
    }
    transaction.commit().await.context("提交数据库升级步骤失败")
}

async fn read_version(connection: &mut AnyConnection) -> Result<Version> {
    let rows = sqlx::query(LEDGER_ROWS)
        .fetch_all(connection)
        .await
        .context("读取数据库版本台账失败")?;
    if let Some(newest) = rows.first() {
        let required: i64 = newest.try_get("version")?;
        ensure!(
            required <= TARGET as i64,
            "数据库最低需要结构版本 {required}，当前程序最高支持版本 {TARGET}，请使用该版本或更高版本"
        );
    }
    ensure!(rows.len() <= TARGET, "数据库版本记录超出内置升级范围");
    let mut version = Version {
        has_ledger: true,
        ..Version::default()
    };
    for (index, row) in rows.into_iter().rev().enumerate() {
        let number: i64 = row.try_get("version")?;
        let started: i64 = row.try_get("started_at")?;
        let applied: i64 = row.try_get("applied_at")?;
        ensure!(
            number == (index + 1) as i64 && !version.pending,
            "数据库版本台账不连续"
        );
        ensure!(
            started > 0 && (applied == 0 || applied >= started),
            "数据库升级记录时间不合法"
        );
        ensure!(
            row::utf8(&row, "checksum")? == checksum(STEPS[index]),
            "数据库升级步骤 {number} 的校验标识不匹配"
        );
        if applied == 0 {
            version.pending = true;
        } else {
            version.applied += 1;
        }
    }
    Ok(version)
}

fn validate_legacy(catalog: &Catalog) -> Result<()> {
    let known = tables(V1)
        .map(|ddl| table_definition(ddl).map(|(name, _)| name))
        .collect::<Result<BTreeSet<_>>>()?;
    let mut historical = catalog
        .tables()
        .filter(|table| *table != LEDGER_TABLE)
        .peekable();
    ensure!(
        historical.peek().is_none()
            || (catalog.contains("admin") && historical.all(|table| known.contains(table))),
        "当前数据库既非空库，也不符合支持的无版本历史结构，请核对数据库与恢复点"
    );
    Ok(())
}

async fn start_step(
    connection: &mut AnyConnection,
    backend: Backend,
    number: i64,
    step: &[&str],
) -> Result<()> {
    let insert = match backend {
        Backend::Postgres => {
            "INSERT INTO tunnel_schema_versions(version,checksum,started_at) VALUES($1,$2,$3)"
        }
        _ => "INSERT INTO tunnel_schema_versions(version,checksum,started_at) VALUES(?,?,?)",
    };
    sqlx::query(insert)
        .bind(number)
        .bind(checksum(step))
        .bind(tunnel_pki::now())
        .execute(connection)
        .await
        .context("保存数据库最低版本门槛失败")?;
    Ok(())
}

async fn run_step(
    connection: &mut AnyConnection,
    backend: Backend,
    number: i64,
    step: &[&str],
) -> Result<()> {
    let current = Catalog::read(connection, backend).await?;
    if number == audit_width::VERSION as i64 {
        audit_width::apply(connection, backend, &current).await?;
    } else if number == native_ports::SQL_VERSION {
        native_ports::apply(connection, backend, &current).await?;
    } else {
        for ddl in tables(step) {
            let (name, _) = table_definition(ddl)?;
            if current.contains(name) {
                current.validate(ddl, true)?;
            } else {
                sqlx::query(&dialect_ddl(backend, ddl))
                    .execute(&mut *connection)
                    .await
                    .with_context(|| format!("数据库升级步骤 {number} 创建表 {name} 失败"))?;
            }
        }
    }
    for ddl in index_statements(step) {
        indexes::install(connection, backend, ddl)
            .await
            .with_context(|| format!("数据库升级步骤 {number} 安装索引失败"))?;
    }
    let upgraded = Catalog::read(connection, backend).await?;
    for ddl in tables(step) {
        upgraded.validate(ddl, true)?;
    }
    let update = match backend {
        Backend::Postgres => {
            "UPDATE tunnel_schema_versions SET applied_at=GREATEST(started_at,$1) WHERE version=$2 AND applied_at=0"
        }
        Backend::Mysql => {
            "UPDATE tunnel_schema_versions SET applied_at=GREATEST(started_at,?) WHERE version=? AND applied_at=0"
        }
        Backend::Sqlite => {
            "UPDATE tunnel_schema_versions SET applied_at=MAX(started_at,?) WHERE version=? AND applied_at=0"
        }
    };
    let result = sqlx::query(update)
        .bind(tunnel_pki::now())
        .bind(number)
        .execute(connection)
        .await
        .context("保存数据库升级结果失败")?;
    ensure!(result.rows_affected() == 1, "数据库升级记录已变更");
    Ok(())
}

fn checksum(step: &[&str]) -> String {
    tunnel_pki::fingerprint(step.concat().as_bytes())
}

pub(super) fn installed_statements() -> impl Iterator<Item = &'static str> {
    STEPS.iter().flat_map(|step| tables(step)).filter(|ddl| {
        (!ddl.starts_with("CREATE TABLE IF NOT EXISTS operation_audit (")
            || *ddl == audit_width::DDL)
            && (!ddl.starts_with("CREATE TABLE IF NOT EXISTS native_routes (")
                || *ddl == native_ports::DDL)
    })
}

pub(super) fn is_internal_table(name: &str) -> bool {
    name == LEDGER_TABLE
}

fn statements<'a>(step: &'a [&str]) -> impl Iterator<Item = &'a str> {
    step.iter()
        .flat_map(|ddl| ddl.split(';'))
        .map(str::trim)
        .filter(|ddl| !ddl.is_empty())
}

fn tables<'a>(step: &'a [&str]) -> impl Iterator<Item = &'a str> {
    statements(step).filter(|ddl| !ddl.starts_with(indexes::PREFIX))
}

fn index_statements<'a>(step: &'a [&str]) -> impl Iterator<Item = &'a str> {
    statements(step).filter(|ddl| ddl.starts_with(indexes::PREFIX))
}

pub(super) fn dialect_ddl(backend: Backend, statement: &str) -> Cow<'_, str> {
    if matches!(backend, Backend::Mysql) {
        return Cow::Owned(format!(
            "{statement} ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ));
    }
    Cow::Borrowed(statement)
}
