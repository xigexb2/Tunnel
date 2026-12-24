//! 将历史 PROXY v2 约束升级为同时接受 v1 和 v2。

use super::{Backend, MaintenanceSession};
use crate::database::connection::{Bind, RuntimeConnection};
use anyhow::{Context, Result, ensure};

const TABLE: &str = "native_route_proxy_protocol";

/// 约束变化必须纳入版本升级，避免旧库在写入 v1 时被数据库拒绝。
pub(super) async fn run(session: &mut MaintenanceSession<'_>, backend: Backend) -> Result<()> {
    match backend {
        Backend::Sqlite => sqlite(session).await,
        Backend::Postgres => postgres(session).await,
        Backend::Mysql => mysql(session).await,
    }
}

async fn sqlite(session: &mut MaintenanceSession<'_>) -> Result<()> {
    let row = session
        .fetch_one(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
            &[TABLE.into()],
        )
        .await
        .context("读取 PROXY 协议表定义失败")?;
    let original = row.required_text(0)?;
    if original.to_ascii_lowercase().contains("check(version in") {
        return Ok(());
    }
    let old = "CHECK(version=2)";
    ensure!(
        original.matches(old).count() == 1,
        "SQLite PROXY 协议约束与历史版本不一致"
    );
    let updated = original.replacen(old, "CHECK(version IN (1,2))", 1);
    session.statement("PRAGMA writable_schema=ON").await?;
    let result = async {
        let changed = session
            .execute(
                "UPDATE sqlite_master SET sql=? WHERE type='table' AND name=? AND sql=?",
                &[
                    Bind::Text(Some(&updated)),
                    Bind::Text(Some(TABLE)),
                    Bind::Text(Some(&original)),
                ],
            )
            .await?;
        ensure!(changed == 1, "更新 SQLite PROXY 协议约束失败");
        session.statement("PRAGMA writable_schema=OFF").await?;
        let version = session
            .fetch_one("PRAGMA schema_version", &[])
            .await?
            .required_number(0)?;
        let next = version.checked_add(1).context("SQLite schema 版本号溢出")?;
        session
            .statement(&format!("PRAGMA schema_version={next}"))
            .await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if result.is_err() {
        let _ = session.statement("PRAGMA writable_schema=OFF").await;
    }
    result
}

async fn postgres(session: &mut MaintenanceSession<'_>) -> Result<()> {
    session
        .statement(&format!(
            "ALTER TABLE {TABLE} DROP CONSTRAINT IF EXISTS native_route_proxy_protocol_version_check"
        ))
        .await
        .context("删除 PostgreSQL PROXY 协议旧约束失败")?;
    session
        .statement(&format!(
            "ALTER TABLE {TABLE} ADD CONSTRAINT native_route_proxy_protocol_version_check CHECK(version IN (1,2))"
        ))
        .await
        .context("添加 PostgreSQL PROXY 协议约束失败")
}

async fn mysql(session: &mut MaintenanceSession<'_>) -> Result<()> {
    let rows = session
        .fetch_all(
            "SELECT c.CONSTRAINT_NAME,c.CHECK_CLAUSE
             FROM information_schema.CHECK_CONSTRAINTS c
             JOIN information_schema.TABLE_CONSTRAINTS t
               ON t.CONSTRAINT_SCHEMA=c.CONSTRAINT_SCHEMA
              AND t.CONSTRAINT_NAME=c.CONSTRAINT_NAME
             WHERE c.CONSTRAINT_SCHEMA=DATABASE()
               AND t.TABLE_NAME=?
               AND t.CONSTRAINT_TYPE='CHECK'",
            &[TABLE.into()],
        )
        .await
        .context("读取 MySQL PROXY 协议约束失败")?;
    for row in &rows {
        let name = row.required_text(0)?;
        let clause = row.required_text(1)?.to_ascii_lowercase();
        if !clause.contains("version") {
            continue;
        }
        if clause.contains("1") && clause.contains("2") && clause.contains("in") {
            return Ok(());
        }
        ensure!(
            name.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "MySQL PROXY 协议约束名称无效"
        );
        session
            .statement(&format!("ALTER TABLE {TABLE} DROP CHECK `{name}`"))
            .await
            .context("删除 MySQL PROXY 协议旧约束失败")?;
    }
    session
        .statement(&format!(
            "ALTER TABLE {TABLE} ADD CONSTRAINT native_route_proxy_protocol_version_check CHECK(version IN (1,2))"
        ))
        .await
        .context("添加 MySQL PROXY 协议约束失败")
}
