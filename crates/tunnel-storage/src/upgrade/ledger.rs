//! 版本台账在首个 DDL 前提交待迁移记录，进程重启时按实际结构重放。

pub(super) mod client_registry;
mod retry;
mod steps;

use super::{
    audit_width,
    catalog::{Catalog, table_definition},
    connection::{MigrationConnection, MigrationSession, RuntimeConnection},
    indexes, native_ports,
};
use crate::{Backend, mappings::lifecycle::versions as mapping_versions};
use anyhow::{Context, Result, ensure};
use std::{borrow::Cow, collections::BTreeSet, sync::LazyLock};
use steps::{STEPS, V1};

const LEDGER_TABLE: &str = "tunnel_schema_versions";
const LEDGER_DDL: &str = "CREATE TABLE IF NOT EXISTS tunnel_schema_versions (\
    version BIGINT PRIMARY KEY, checksum VARCHAR(64) NOT NULL, started_at BIGINT NOT NULL, \
    applied_at BIGINT NOT NULL DEFAULT 0)";
pub(super) const LEDGER_ROWS: &str = "SELECT version,checksum,started_at,applied_at FROM tunnel_schema_versions ORDER BY version DESC LIMIT 1024";

const TARGET: usize = STEPS.len();
// 每个新业务会话仍逐项比对数据库台账，本地内置语句摘要仅计算一次。
static CHECKSUMS: LazyLock<[String; TARGET]> = LazyLock::new(|| {
    std::array::from_fn(|index| tunnel_pki::fingerprint(STEPS[index].concat().as_bytes()))
});

#[derive(Default)]
pub(super) struct Version {
    applied: usize,
    pending: bool,
    has_ledger: bool,
    pub(super) has_recovery_fence: bool,
}

impl Version {
    pub(super) fn complete(&self) -> bool {
        self.applied == TARGET && !self.pending
    }

    pub(super) fn describe(&self) -> (usize, Option<usize>, usize, bool) {
        (
            self.applied,
            self.pending.then_some(self.applied + 1),
            TARGET,
            !self.has_ledger,
        )
    }
}

pub(super) async fn inspect(
    connection: &mut MigrationConnection,
    backend: Backend,
) -> Result<Version> {
    let connection = &mut connection.session();
    let catalog = Catalog::read(connection, backend).await?;
    let mut version = if catalog.contains(LEDGER_TABLE) {
        catalog.validate(LEDGER_DDL, true)?;
        validate_version(connection.ledger_rows().await?)?
    } else {
        Version::default()
    };
    version.has_recovery_fence = catalog.contains(super::maintenance::recovery::TABLE);
    if !version.has_ledger || (!version.pending && version.applied == 0) {
        validate_legacy(&catalog)?;
    }
    for (index, step) in STEPS.iter().enumerate() {
        for ddl in tables(step) {
            if table_definition(ddl)?.0 == audit_width::TABLE {
                // 审计表只有一个当前结构，由台账状态选出 V1、V9 或可续跑的过渡状态
                continue;
            }
            let (table, _) = table_definition(ddl)?;
            if !client_registry::allow_partial(&catalog, table, version.applied, version.pending)? {
                catalog.validate(ddl, index < version.applied)?;
            }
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

pub(super) async fn require_current(
    connection: &mut impl super::connection::RuntimeConnection,
) -> Result<()> {
    ensure!(
        validate_version(connection.ledger_rows().await?)?.complete(),
        "数据库升级尚未完成，拒绝开放业务连接"
    );
    Ok(())
}

pub(super) async fn upgrade(
    connection: &mut MigrationConnection,
    backend: Backend,
    version: Version,
) -> Result<()> {
    tracing::info!(
        source_version = version.applied,
        target_version = TARGET,
        "开始数据库升级"
    );
    if !version.has_ledger {
        connection
            .statement(&dialect_ddl(backend, LEDGER_DDL))
            .await
            .context("创建数据库版本台账失败")?;
    }
    for (index, step) in STEPS.iter().enumerate().skip(version.applied) {
        let number = (index + 1) as i64;
        tracing::info!(step = number, target_version = TARGET, "执行数据库升级步骤");
        if !(version.pending && index == version.applied) {
            start_step(
                &mut connection.session(),
                backend,
                number,
                &CHECKSUMS[index],
            )
            .await?;
        }
        retry::run(connection, backend, number, step).await?;
        tracing::info!(step = number, "数据库升级步骤已通过结构校验");
    }
    tracing::info!(target_version = TARGET, "数据库升级完成");
    Ok(())
}

fn validate_version(rows: Vec<super::connection::LedgerRow>) -> Result<Version> {
    if let Some(&(required, ..)) = rows.first() {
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
    for (index, (number, stored_checksum, started, applied)) in rows.into_iter().rev().enumerate() {
        ensure!(
            number == (index + 1) as i64 && !version.pending,
            "数据库版本台账不连续"
        );
        ensure!(
            started > 0 && (applied == 0 || applied >= started),
            "数据库升级记录时间不合法"
        );
        ensure!(
            stored_checksum == CHECKSUMS[index],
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
        .filter(|table| *table != LEDGER_TABLE && *table != super::maintenance::recovery::TABLE)
        .peekable();
    ensure!(
        historical.peek().is_none()
            || (catalog.contains("admin") && historical.all(|table| known.contains(table))),
        "当前数据库既非空库，也不符合支持的无版本历史结构，请核对数据库与恢复点"
    );
    Ok(())
}

async fn start_step(
    connection: &mut MigrationSession<'_>,
    backend: Backend,
    number: i64,
    checksum: &str,
) -> Result<()> {
    let insert = match backend {
        Backend::Postgres => {
            "INSERT INTO tunnel_schema_versions(version,checksum,started_at) VALUES($1,$2,$3)"
        }
        _ => "INSERT INTO tunnel_schema_versions(version,checksum,started_at) VALUES(?,?,?)",
    };
    connection
        .execute(
            insert,
            &[number.into(), checksum.into(), tunnel_pki::now().into()],
        )
        .await
        .context("保存数据库最低版本门槛失败")?;
    Ok(())
}

async fn run_step(
    connection: &mut MigrationSession<'_>,
    backend: Backend,
    number: i64,
    step: &[&str],
) -> Result<()> {
    let current = Catalog::read(connection, backend).await?;
    if number == audit_width::VERSION as i64 {
        audit_width::apply(connection, backend, &current).await?;
    } else if number == native_ports::SQL_VERSION {
        native_ports::apply(connection, backend, &current).await?;
    } else if number == client_registry::VERSION as i64 {
        client_registry::apply(connection, backend).await?;
    } else {
        for ddl in tables(step) {
            let (name, _) = table_definition(ddl)?;
            if current.contains(name) {
                current.validate(ddl, true)?;
            } else {
                connection
                    .statement(&dialect_ddl(backend, ddl))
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
    if number == mapping_versions::UPGRADE_VERSION {
        connection.statement(mapping_versions::BACKFILL).await?;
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
    let updated = connection
        .execute(update, &[tunnel_pki::now().into(), number.into()])
        .await
        .context("保存数据库升级结果失败")?;
    ensure!(updated == 1, "数据库升级记录已变更");
    Ok(())
}

pub(super) fn installed_statements() -> impl Iterator<Item = &'static str> {
    STEPS.iter().flat_map(|step| tables(step)).filter(|ddl| {
        if let Ok((name, _)) = table_definition(ddl)
            && name != client_registry::canonical_table(name)
        {
            return false;
        }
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
    statements(step)
        .filter(|ddl| !ddl.starts_with(indexes::PREFIX) && *ddl != mapping_versions::BACKFILL)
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
