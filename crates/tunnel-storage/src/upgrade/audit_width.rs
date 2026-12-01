//! 放宽操作审计的动作字段，保留 SQLite 历史记录中的完整动作名

use super::catalog::Catalog;
use super::connection::{MigrationSession, RuntimeConnection};
use crate::{Backend, history};
use anyhow::{Context, Result};

pub(super) const VERSION: usize = 9;
pub(super) const TABLE: &str = "operation_audit";
pub(super) const DDL: &str = "CREATE TABLE IF NOT EXISTS operation_audit (
    happened_at BIGINT NOT NULL, id VARCHAR(36) NOT NULL, category VARCHAR(16) NOT NULL,
    owner VARCHAR(40) NOT NULL, subject VARCHAR(96) NOT NULL, source_addr VARCHAR(80) NOT NULL,
    action VARCHAR(64) NOT NULL, reason VARCHAR(48) NOT NULL, generation VARCHAR(36) NOT NULL,
    protocol_version VARCHAR(32) NOT NULL, PRIMARY KEY(happened_at,id)
)";

pub(super) fn legacy_ddl() -> Result<&'static str> {
    history::HISTORY_SCHEMA
        .split(';')
        .map(str::trim)
        .find(|ddl| ddl.starts_with("CREATE TABLE IF NOT EXISTS operation_audit ("))
        .context("找不到原审计表定义")
}

/// MySQL 的 DDL 可能在台账确认前已提交，待装载阶段识别两种有效结构
pub(super) fn validate_pending(catalog: &Catalog) -> Result<()> {
    if catalog.validate(DDL, true).is_ok() {
        return Ok(());
    }
    catalog.validate(legacy_ddl()?, true)
}

pub(super) async fn apply(
    connection: &mut MigrationSession<'_>,
    backend: Backend,
    current: &Catalog,
) -> Result<()> {
    if current.validate(DDL, true).is_ok() {
        return Ok(());
    }
    current.validate(legacy_ddl()?, true)?;
    let statements = match backend {
        Backend::Postgres => {
            &["ALTER TABLE operation_audit ALTER COLUMN action TYPE VARCHAR(64)"][..]
        }
        Backend::Mysql => {
            &["ALTER TABLE operation_audit MODIFY COLUMN action VARCHAR(64) NOT NULL"][..]
        }
        Backend::Sqlite => &[
            "ALTER TABLE operation_audit RENAME TO operation_audit_v9_previous",
            DDL,
            "INSERT INTO operation_audit (happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) \
             SELECT happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version \
             FROM operation_audit_v9_previous",
            "DROP TABLE operation_audit_v9_previous",
        ][..],
    };
    // PostgreSQL 和 SQLite 由调用方持有同一事务，MySQL 变更可按目录状态重试
    for statement in statements {
        connection
            .statement(statement)
            .await
            .context("扩展审计动作字段失败")?;
    }
    Ok(())
}
