//! 空库一次初始化当前结构，业务连接只接受已完成的当前格式。

use super::{
    catalog::{Catalog, table_definition},
    connection::{MaintenanceConnection, MaintenanceSession, RuntimeConnection},
    definition, indexes,
    maintenance::recovery,
    runtime_state,
};
use crate::Backend;
use anyhow::{Context, Result, ensure};
use std::{borrow::Cow, collections::BTreeSet, sync::LazyLock};

const TABLE: &str = "tunnel_schema";
pub(super) const DDL: &str = "CREATE TABLE IF NOT EXISTS tunnel_schema (
    id BIGINT PRIMARY KEY CHECK(id=1), signature VARCHAR(64) NOT NULL,
    ready BIGINT NOT NULL CHECK(ready IN (0,1)))";
pub(super) const SELECT: &str = "SELECT signature,ready FROM tunnel_schema WHERE id=1";

static SIGNATURE: LazyLock<String> = LazyLock::new(|| {
    let definitions = [definition::TABLES, definition::INDEXES, &[DDL]].concat();
    let material = format!(
        "{}\nformat-release:{}",
        definitions.join(",\n"),
        env!("CARGO_PKG_VERSION")
    );
    tunnel_pki::fingerprint(material.as_bytes())
});

pub(super) enum State {
    Empty,
    Initializing,
    Ready,
    Upgrade,
}

/// 维护命令只接受当前格式，不允许把升级路径当作空库初始化或冷恢复。
pub(super) async fn inspect(
    connection: &mut MaintenanceConnection,
    backend: Backend,
) -> Result<Option<bool>> {
    Ok(match startup(connection, backend).await? {
        State::Empty => None,
        State::Initializing => Some(false),
        State::Ready => Some(true),
        State::Upgrade => anyhow::bail!("旧版数据库须先正常启动服务完成升级"),
    })
}

/// 先读取格式登记，单向升级还须在持有排他锁后核对完整源结构。
pub(super) async fn startup(
    connection: &mut MaintenanceConnection,
    backend: Backend,
) -> Result<State> {
    let session = &mut connection.session();
    let catalog = Catalog::read(session, backend).await?;
    if !catalog.contains(TABLE) {
        ensure!(
            catalog.tables().next().is_none(),
            "发现旧版或其他数据库结构，请使用空数据库安装当前版本"
        );
        return Ok(State::Empty);
    }
    catalog.validate(DDL, true)?;
    let Some((signature, ready)) = session.schema_format().await? else {
        ensure!(
            catalog.tables().eq([TABLE]),
            "数据库缺少有效格式登记，请核对数据库或恢复备份"
        );
        return Ok(State::Initializing);
    };
    if super::upgrade::supported(backend, &signature, ready) {
        // 仅原版完整库可用原程序完成受控恢复，MySQL 升级中间态只能由当前版本续做。
        if ready == 1 {
            catalog.validate(recovery::SCHEMA, true)?;
            ensure!(
                session
                    .fetch_optional(recovery::BLOCKING_SLOT_SQL, &[])
                    .await?
                    .is_none(),
                "v0.0.1-v0.0.3 数据库尚未完成受控恢复，请先使用原版本程序完成受控恢复，再启动当前版本升级"
            );
        }
        return Ok(State::Upgrade);
    }
    let ready = check(&signature, ready)?;
    validate_catalog(session, backend, &catalog, ready).await?;
    Ok(if ready {
        State::Ready
    } else {
        State::Initializing
    })
}

/// 当前格式签名用于校验冷恢复归档中的原生 SQL 导出记录。
pub(super) fn cold_signature() -> &'static str {
    SIGNATURE.as_str()
}

/// 导入只搬运结构与数据。此时任何可用的结构登记都属于意外输入。
pub(super) async fn validate_cold_import(
    connection: &mut MaintenanceConnection,
    backend: Backend,
) -> Result<()> {
    let session = &mut connection.session();
    let catalog = Catalog::read(session, backend).await?;
    catalog.validate(DDL, true)?;
    ensure!(
        session.schema_format().await?.is_none(),
        "冷恢复导入包含意外的数据库格式登记"
    );
    validate_catalog(session, backend, &catalog, true).await
}

pub(super) async fn validate_catalog(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    catalog: &Catalog,
    ready: bool,
) -> Result<()> {
    let expected = tables()
        .map(|ddl| table_definition(ddl).map(|(name, _)| name))
        .collect::<Result<BTreeSet<_>>>()?;
    for name in catalog.tables() {
        ensure!(
            name == TABLE || expected.contains(name),
            "数据库存在不属于当前格式的表 {name}"
        );
    }
    for ddl in tables() {
        catalog.validate(&runtime_state::table_ddl(backend, ddl), ready)?;
    }
    if ready {
        for ddl in index_statements() {
            indexes::validate(session, backend, ddl).await?;
        }
    }
    Ok(())
}

/// 业务连接准入时校验格式指纹和就绪位，拒绝在未完成结构上执行 SQL
pub(super) async fn require_current(connection: &mut impl RuntimeConnection) -> Result<()> {
    let (signature, ready) = connection
        .schema_format()
        .await?
        .context("当前数据库没有有效格式登记")?;
    ensure!(check(&signature, ready)?, "数据库初始化尚未完成");
    Ok(())
}

fn check(signature: &str, ready: i64) -> Result<bool> {
    ensure!(
        signature == SIGNATURE.as_str() && matches!(ready, 0 | 1),
        "未知或不受支持的数据库格式，禁止降级，请核对程序版本与数据库备份"
    );
    Ok(ready == 1)
}

/// 安装当前结构并登记就绪，SQLite 与 PostgreSQL 使用事务，MySQL 通过就绪位重入
pub(super) async fn initialize(
    connection: &mut MaintenanceConnection,
    backend: Backend,
) -> Result<()> {
    if matches!(backend, Backend::Mysql) {
        // MySQL 的 DDL 隐式提交。先登记本版格式，重启时只接续属于本版的创建操作。
        install(&mut connection.session(), backend).await?;
    } else {
        let mut transaction = connection.begin(true).await?;
        install(&mut transaction.session(), backend).await?;
        transaction.commit().await?;
    }
    Ok(())
}

async fn install(connection: &mut MaintenanceSession<'_>, backend: Backend) -> Result<()> {
    connection.statement(&dialect_ddl(backend, DDL)).await?;
    if connection.schema_format().await?.is_none() {
        let insert = match backend {
            Backend::Postgres => "INSERT INTO tunnel_schema(id,signature,ready) VALUES(1,$1,0)",
            Backend::Sqlite | Backend::Mysql => {
                "INSERT INTO tunnel_schema(id,signature,ready) VALUES(1,?,0)"
            }
        };
        connection
            .execute(insert, &[SIGNATURE.as_str().into()])
            .await?;
    }
    for ddl in tables() {
        connection
            .statement(&dialect_ddl(backend, ddl))
            .await
            .with_context(|| {
                format!(
                    "创建数据库表 {} 失败",
                    table_definition(ddl).map_or("?", |(name, _)| name)
                )
            })?;
    }
    for ddl in index_statements() {
        indexes::install(connection, backend, ddl).await?;
    }
    let catalog = Catalog::read(connection, backend).await?;
    for ddl in tables() {
        catalog.validate(&runtime_state::table_ddl(backend, ddl), true)?;
    }
    let changed = connection
        .execute(
            "UPDATE tunnel_schema SET ready=1 WHERE id=1 AND ready=0",
            &[],
        )
        .await?;
    ensure!(changed == 1, "数据库初始化状态已变化");
    Ok(())
}

pub(super) fn tables() -> impl Iterator<Item = &'static str> {
    statements(definition::TABLES).filter(|ddl| !ddl.starts_with(indexes::PREFIX))
}

pub(super) fn index_statements() -> impl Iterator<Item = &'static str> {
    statements(definition::TABLES)
        .chain(statements(definition::INDEXES))
        .filter(|ddl| ddl.starts_with(indexes::PREFIX))
}

fn statements(definitions: &'static [&'static str]) -> impl Iterator<Item = &'static str> {
    definitions
        .iter()
        .flat_map(|ddl| ddl.split(';'))
        .map(str::trim)
        .filter(|ddl| !ddl.is_empty())
}

pub(super) fn dialect_ddl(backend: Backend, statement: &str) -> Cow<'_, str> {
    if matches!(backend, Backend::Mysql) {
        Cow::Owned(format!(
            "{statement} ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ))
    } else {
        runtime_state::table_ddl(backend, statement)
    }
}
