//! 将 v0.0.1-v0.0.6 的单安全组结构升级为当前的全局、有序安全组结构。

use super::format;
use crate::{
    Backend,
    database::connection::{Bind, MaintenanceSession, RuntimeConnection},
};
use anyhow::{Context, Result};

const CHANGED_TABLES: [&str; 6] = [
    "clients",
    "account_routes",
    "native_routes",
    "ingress_security_groups",
    "ingress_security_bindings",
    "ingress_security_client_bindings",
];

pub(super) fn changed_table(name: &str) -> bool {
    CHANGED_TABLES.contains(&name)
}

/// 旧版客户端和映射表定义。旧表没有备注及安全组应用开关。
pub(super) fn legacy_definition(name: &str) -> Option<&'static str> {
    match name {
        "clients" => Some(
            "CREATE TABLE IF NOT EXISTS clients (id VARCHAR(36) PRIMARY KEY, label TEXT NOT NULL)",
        ),
        "account_routes" => Some(
            "CREATE TABLE IF NOT EXISTS account_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label TEXT NOT NULL, kind VARCHAR(8) NOT NULL, provider VARCHAR(36) NOT NULL, target TEXT NOT NULL, enabled BIGINT NOT NULL DEFAULT 1, PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id))",
        ),
        "native_routes" => Some(
            "CREATE TABLE IF NOT EXISTS native_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label VARCHAR(120) NOT NULL, kind VARCHAR(8) NOT NULL, provider VARCHAR(36), target TEXT NOT NULL, enabled BIGINT NOT NULL, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535), udp_responses BIGINT NOT NULL DEFAULT -1 CHECK(udp_responses BETWEEN -1 AND 1024), udp_timeout_ms BIGINT NOT NULL DEFAULT -1 CHECK(udp_timeout_ms BETWEEN -1 AND 60000), PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id))",
        ),
        "ingress_security_groups" => Some(
            "CREATE TABLE IF NOT EXISTS ingress_security_groups (owner VARCHAR(40) NOT NULL, id VARCHAR(36) NOT NULL, name VARCHAR(120) NOT NULL, description VARCHAR(360) NOT NULL, enabled BIGINT NOT NULL, default_action VARCHAR(5) NOT NULL, rules TEXT NOT NULL, PRIMARY KEY(owner,id), UNIQUE(owner,name), FOREIGN KEY(owner) REFERENCES accounts(username))",
        ),
        "ingress_security_bindings" => Some(
            "CREATE TABLE IF NOT EXISTS ingress_security_bindings (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, group_id VARCHAR(36) NOT NULL, PRIMARY KEY(owner,path), FOREIGN KEY(owner,group_id) REFERENCES ingress_security_groups(owner,id))",
        ),
        "ingress_security_client_bindings" => None,
        _ => None,
    }
}

/// v0.0.6 之后曾经存在过未登记版本的备注字段，兼容这类已部署数据库。
pub(super) fn legacy_alternatives(name: &str) -> &'static [&'static str] {
    match name {
        "clients" => &[
            "CREATE TABLE IF NOT EXISTS clients (id VARCHAR(36) PRIMARY KEY, label TEXT NOT NULL, note VARCHAR(360) NOT NULL DEFAULT '')",
        ],
        "account_routes" => &[
            "CREATE TABLE IF NOT EXISTS account_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label TEXT NOT NULL, note VARCHAR(360) NOT NULL DEFAULT '', kind VARCHAR(8) NOT NULL, provider VARCHAR(36) NOT NULL, target TEXT NOT NULL, enabled BIGINT NOT NULL DEFAULT 1, PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id))",
        ],
        "native_routes" => &[
            "CREATE TABLE IF NOT EXISTS native_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label VARCHAR(120) NOT NULL, kind VARCHAR(8) NOT NULL, provider VARCHAR(36) NOT NULL, target TEXT NOT NULL, enabled BIGINT NOT NULL, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535), udp_responses BIGINT NOT NULL DEFAULT -1 CHECK(udp_responses BETWEEN -1 AND 1024), udp_timeout_ms BIGINT NOT NULL DEFAULT -1 CHECK(udp_timeout_ms BETWEEN -1 AND 60000), PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id))",
            "CREATE TABLE IF NOT EXISTS native_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label VARCHAR(120) NOT NULL, kind VARCHAR(8) NOT NULL, provider VARCHAR(36), target TEXT NOT NULL, enabled BIGINT NOT NULL, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535), udp_responses BIGINT NOT NULL DEFAULT -1 CHECK(udp_responses BETWEEN -1 AND 1024), udp_timeout_ms BIGINT NOT NULL DEFAULT -1 CHECK(udp_timeout_ms BETWEEN -1 AND 60000), PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id))",
            "CREATE TABLE IF NOT EXISTS native_routes (owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, label VARCHAR(120) NOT NULL, note VARCHAR(360) NOT NULL DEFAULT '', kind VARCHAR(8) NOT NULL, provider VARCHAR(36), target TEXT NOT NULL, enabled BIGINT NOT NULL, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535), udp_responses BIGINT NOT NULL DEFAULT -1 CHECK(udp_responses BETWEEN -1 AND 1024), udp_timeout_ms BIGINT NOT NULL DEFAULT -1 CHECK(udp_timeout_ms BETWEEN -1 AND 60000), PRIMARY KEY(owner,path), FOREIGN KEY(owner) REFERENCES accounts(username), FOREIGN KEY(provider) REFERENCES clients(id))",
        ],
        "ingress_security_groups" => &[
            "CREATE TABLE IF NOT EXISTS ingress_security_groups (owner VARCHAR(40) NOT NULL, id VARCHAR(36) NOT NULL, name VARCHAR(120) NOT NULL, description VARCHAR(360) NOT NULL, enabled BIGINT NOT NULL, global_enabled BIGINT NOT NULL DEFAULT 0, default_action VARCHAR(5) NOT NULL, rules TEXT NOT NULL, PRIMARY KEY(owner,id), UNIQUE(owner,name), FOREIGN KEY(owner) REFERENCES accounts(username))",
        ],
        _ => &[],
    }
}

pub(super) async fn migrate(session: &mut MaintenanceSession<'_>, backend: Backend) -> Result<()> {
    add_column(
        session,
        backend,
        "clients",
        "note",
        "VARCHAR(360) NOT NULL DEFAULT ''",
    )
    .await?;
    add_column(
        session,
        backend,
        "clients",
        "apply_global_security_group",
        "BIGINT NOT NULL DEFAULT 1",
    )
    .await?;
    add_column(
        session,
        backend,
        "account_routes",
        "note",
        "VARCHAR(360) NOT NULL DEFAULT ''",
    )
    .await?;
    add_column(
        session,
        backend,
        "account_routes",
        "apply_global_security_group",
        "BIGINT NOT NULL DEFAULT 1",
    )
    .await?;
    add_column(
        session,
        backend,
        "public_certificates",
        "issuance_provider",
        "VARCHAR(16)",
    )
    .await?;
    add_column(
        session,
        backend,
        "public_certificates",
        "enabled",
        "BIGINT NOT NULL DEFAULT 1",
    )
    .await?;
    add_column(
        session,
        backend,
        "public_certificates",
        "issuance_enabled",
        "BIGINT NOT NULL DEFAULT 0",
    )
    .await?;
    add_column(
        session,
        backend,
        "public_certificates",
        "issuance_email",
        "VARCHAR(254)",
    )
    .await?;
    add_column(
        session,
        backend,
        "public_certificates",
        "issuance_dns_provider",
        "VARCHAR(32)",
    )
    .await?;
    add_column(
        session,
        backend,
        "public_certificates",
        "issuance_sealed_credentials",
        "TEXT",
    )
    .await?;
    add_column(
        session,
        backend,
        "public_certificates",
        "issuance_revision",
        "BIGINT NOT NULL DEFAULT 0",
    )
    .await?;
    add_column(
        session,
        backend,
        "account_routes",
        "apply_client_security_group",
        "BIGINT NOT NULL DEFAULT 1",
    )
    .await?;
    add_column(
        session,
        backend,
        "native_routes",
        "note",
        "VARCHAR(360) NOT NULL DEFAULT ''",
    )
    .await?;
    add_column(
        session,
        backend,
        "native_routes",
        "apply_global_security_group",
        "BIGINT NOT NULL DEFAULT 1",
    )
    .await?;
    add_column(
        session,
        backend,
        "native_routes",
        "apply_client_security_group",
        "BIGINT NOT NULL DEFAULT 1",
    )
    .await?;
    if matches!(backend, Backend::Mysql) {
        session.statement("SET FOREIGN_KEY_CHECKS=0").await?;
    }
    let result = migrate_security_tables(session, backend).await;
    if matches!(backend, Backend::Mysql) {
        session.statement("SET FOREIGN_KEY_CHECKS=1").await?;
    }
    result
}

async fn add_column(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<()> {
    if session
        .fetch_optional(column_query(backend), &[table.into(), column.into()])
        .await?
        .is_some()
    {
        return Ok(());
    }
    session
        .statement(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {definition}"
        ))
        .await
        .with_context(|| format!("升级 {table}.{column} 失败"))
}

fn column_query(backend: Backend) -> &'static str {
    match backend {
        Backend::Sqlite => "SELECT 1 FROM pragma_table_info(?) WHERE name=?",
        Backend::Postgres => {
            "SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=$1 AND column_name=$2"
        }
        Backend::Mysql => {
            "SELECT 1 FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?"
        }
    }
}

async fn migrate_security_tables(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
) -> Result<()> {
    let groups_ready = has_column(session, backend, "ingress_security_groups", "global_order")
        .await?
        && has_column(session, backend, "ingress_security_groups", "global_forced").await?;
    let bindings_ready =
        has_column(session, backend, "ingress_security_bindings", "bind_order").await?;
    let client_bindings_ready = has_column(
        session,
        backend,
        "ingress_security_client_bindings",
        "bind_order",
    )
    .await?;
    if groups_ready && bindings_ready && client_bindings_ready {
        return Ok(());
    }
    // 已有全局字段的表只需继续补齐绑定表，避免重复重建和数据丢失。
    if groups_ready && bindings_ready {
        ensure_binding_table(session, backend, "ingress_security_bindings").await?;
        if !client_bindings_ready {
            if table_exists(session, backend, "ingress_security_client_bindings").await?
                && !table_exists(session, backend, "tunnel_v007_security_client_bindings_old")
                    .await?
            {
                session
                    .statement("ALTER TABLE ingress_security_client_bindings RENAME TO tunnel_v007_security_client_bindings_old")
                    .await?;
            }
            ensure_client_binding_table(session, backend).await?;
            if table_exists(session, backend, "tunnel_v007_security_client_bindings_old").await? {
                session
                    .statement("INSERT INTO ingress_security_client_bindings(owner,client_id,group_id,bind_order) SELECT owner,client_id,group_id,0 FROM tunnel_v007_security_client_bindings_old")
                    .await?;
                session
                    .statement("DROP TABLE tunnel_v007_security_client_bindings_old")
                    .await?;
            }
        }
        return Ok(());
    }
    // 先把旧子表改名，保留旧绑定数据，避免旧的复合外键阻止安全组表重建。
    if !bindings_ready
        && table_exists(session, backend, "ingress_security_bindings").await?
        && !table_exists(session, backend, "tunnel_v007_security_bindings_old").await?
    {
        session
            .statement(
                "ALTER TABLE ingress_security_bindings RENAME TO tunnel_v007_security_bindings_old",
            )
            .await?;
    }
    // 客户端绑定同样引用旧安全组表，必须在重建父表前先改名。
    if !client_bindings_ready
        && table_exists(session, backend, "ingress_security_client_bindings").await?
        && !table_exists(session, backend, "tunnel_v007_security_client_bindings_old").await?
    {
        session
            .statement(
                "ALTER TABLE ingress_security_client_bindings RENAME TO tunnel_v007_security_client_bindings_old",
            )
            .await?;
    }
    if !groups_ready
        && table_exists(session, backend, "ingress_security_groups").await?
        && !table_exists(session, backend, "tunnel_v007_security_groups_old").await?
    {
        session
            .statement(
                "ALTER TABLE ingress_security_groups RENAME TO tunnel_v007_security_groups_old",
            )
            .await?;
    }
    let group = format::tables()
        .find(|ddl| ddl.starts_with("CREATE TABLE IF NOT EXISTS ingress_security_groups "))
        .context("当前格式缺少安全组表定义")?;
    if !table_exists(session, backend, "ingress_security_groups").await? {
        session.statement(group).await?;
    }
    if table_exists(session, backend, "tunnel_v007_security_groups_old").await? {
        let has_global_enabled = has_column(
            session,
            backend,
            "tunnel_v007_security_groups_old",
            "global_enabled",
        )
        .await?;
        let global_enabled = if has_global_enabled {
            "old.global_enabled"
        } else {
            "0"
        };
        session
            .statement(&format!("INSERT INTO ingress_security_groups(owner,id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules) SELECT old.owner,old.id,old.name,old.description,old.enabled,{global_enabled},0,0,old.default_action,old.rules FROM tunnel_v007_security_groups_old old WHERE NOT EXISTS (SELECT 1 FROM ingress_security_groups existing WHERE existing.id=old.id)"))
            .await?;
        session
            .statement("DROP TABLE tunnel_v007_security_groups_old")
            .await?;
    }
    ensure_binding_table(session, backend, "ingress_security_bindings").await?;
    // 旧版每个路径只有一条绑定，迁移为顺序 0 的第一条规则。
    if table_exists(session, backend, "tunnel_v007_security_bindings_old").await? {
        session
            .statement("INSERT INTO ingress_security_bindings(owner,path,group_id,bind_order) SELECT owner,path,group_id,0 FROM tunnel_v007_security_bindings_old")
            .await?;
        session
            .statement("DROP TABLE tunnel_v007_security_bindings_old")
            .await?;
    }
    ensure_client_binding_table(session, backend).await?;
    if table_exists(session, backend, "tunnel_v007_security_client_bindings_old").await? {
        session
            .statement("INSERT INTO ingress_security_client_bindings(owner,client_id,group_id,bind_order) SELECT owner,client_id,group_id,0 FROM tunnel_v007_security_client_bindings_old")
            .await?;
        session
            .statement("DROP TABLE tunnel_v007_security_client_bindings_old")
            .await?;
    }
    Ok(())
}

async fn has_column(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    table: &str,
    column: &str,
) -> Result<bool> {
    Ok(session
        .fetch_optional(column_query(backend), &[table.into(), column.into()])
        .await?
        .is_some())
}

async fn ensure_binding_table(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    table: &str,
) -> Result<()> {
    if !table_exists(session, backend, table).await? {
        return create_binding_table(session).await;
    }
    if column_exists(session, backend, table, "bind_order").await? {
        return Ok(());
    }
    let old = "tunnel_v007_security_bindings_old";
    if !table_exists(session, backend, old).await? {
        session
            .statement(&format!("ALTER TABLE {table} RENAME TO {old}"))
            .await?;
    }
    create_binding_table(session).await?;
    session
        .statement(&format!(
            "INSERT INTO ingress_security_bindings(owner,path,group_id,bind_order) SELECT owner,path,group_id,0 FROM {old}"
        ))
        .await?;
    session
        .statement(&format!("DROP TABLE {old}"))
        .await
        .context("清理安全组旧绑定表失败")
}

async fn create_binding_table(session: &mut MaintenanceSession<'_>) -> Result<()> {
    let ddl = format::tables()
        .find(|ddl| ddl.starts_with("CREATE TABLE IF NOT EXISTS ingress_security_bindings "))
        .context("当前格式缺少安全组绑定表定义")?;
    session.statement(ddl).await.context("创建安全组绑定表失败")
}

async fn ensure_client_binding_table(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
) -> Result<()> {
    if !table_exists(session, backend, "ingress_security_client_bindings").await? {
        let ddl = format::tables()
            .find(|ddl| {
                ddl.starts_with("CREATE TABLE IF NOT EXISTS ingress_security_client_bindings ")
            })
            .context("当前格式缺少客户端安全组绑定表定义")?;
        let ddl = if matches!(backend, Backend::Mysql) {
            ddl.replace(
                "client_id VARCHAR(36) NOT NULL",
                "client_id VARCHAR(36) COLLATE utf8mb4_bin NOT NULL",
            )
        } else {
            ddl.to_owned()
        };
        session.statement(&ddl).await?;
    } else if !column_exists(
        session,
        backend,
        "ingress_security_client_bindings",
        "bind_order",
    )
    .await?
    {
        let old = "tunnel_v007_security_client_bindings_old";
        if !table_exists(session, backend, old).await? {
            session
                .statement(
                    "ALTER TABLE ingress_security_client_bindings RENAME TO tunnel_v007_security_client_bindings_old",
                )
                .await?;
        }
        let ddl = format::tables()
            .find(|ddl| {
                ddl.starts_with("CREATE TABLE IF NOT EXISTS ingress_security_client_bindings ")
            })
            .context("当前格式缺少客户端安全组绑定表定义")?;
        if !table_exists(session, backend, "ingress_security_client_bindings").await? {
            session.statement(ddl).await?;
        }
        session
            .statement("INSERT INTO ingress_security_client_bindings(owner,client_id,group_id,bind_order) SELECT owner,client_id,group_id,0 FROM tunnel_v007_security_client_bindings_old")
            .await?;
        session
            .statement("DROP TABLE tunnel_v007_security_client_bindings_old")
            .await
            .context("清理客户端安全组旧绑定表失败")?;
    }
    Ok(())
}

async fn column_exists(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    table: &str,
    column: &str,
) -> Result<bool> {
    Ok(session
        .fetch_optional(column_query(backend), &[table.into(), column.into()])
        .await?
        .is_some())
}

async fn table_exists(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    table: &str,
) -> Result<bool> {
    let (query, bindings): (&str, Vec<Bind<'_>>) = match backend {
        Backend::Sqlite => (
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            vec![table.into()],
        ),
        Backend::Postgres => (
            "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=$1",
            vec![table.into()],
        ),
        Backend::Mysql => (
            "SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?",
            vec![table.into()],
        ),
    };
    Ok(session.fetch_optional(query, &bindings).await?.is_some())
}
