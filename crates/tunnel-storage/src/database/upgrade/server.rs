//! PostgreSQL 在单个事务内升级，MySQL 在各次隐式提交后按列状态断点续做。

use super::MigrationStep;
use crate::{
    Backend,
    database::connection::{MaintenanceConnection, MaintenanceSession, RuntimeConnection},
};
use anyhow::{Context, Result, bail, ensure};

const ROUTE_TABLES: [&str; 3] = ["native_routes", "native_route_backends", "public_routes"];

const POSTGRES_ADD: &str = "ALTER TABLE public_domain_acme_policies
    ADD COLUMN renew_before_days BIGINT NOT NULL DEFAULT 10 CHECK(renew_before_days BETWEEN 1 AND 60),
    ADD COLUMN issue_options TEXT NOT NULL DEFAULT '{}',
    ADD COLUMN sealed_secrets TEXT NOT NULL DEFAULT ''";
const POSTGRES_DROP_DEFAULTS: &str = "ALTER TABLE public_domain_acme_policies
    ALTER COLUMN issue_options DROP DEFAULT, ALTER COLUMN sealed_secrets DROP DEFAULT";

const MYSQL_PROVIDER: &str = "SELECT IS_NULLABLE FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME='provider'
    AND COLUMN_TYPE='varchar(36)' AND COLLATION_NAME='utf8mb4_bin'";
const MYSQL_POLICY_COLUMNS: &str = "SELECT COLUMN_NAME, IS_NULLABLE FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='public_domain_acme_policies'
    AND ORDINAL_POSITION>14 ORDER BY ORDINAL_POSITION";
const MYSQL_ADD: &str = "ALTER TABLE public_domain_acme_policies
    ADD COLUMN renew_before_days BIGINT NOT NULL DEFAULT 10 CHECK(renew_before_days BETWEEN 1 AND 60),
    ADD COLUMN issue_options TEXT NULL, ADD COLUMN sealed_secrets TEXT NULL";
const MYSQL_FILL: &str = "UPDATE public_domain_acme_policies
    SET issue_options=COALESCE(issue_options,'{}'), sealed_secrets=COALESCE(sealed_secrets,'')
    WHERE issue_options IS NULL OR sealed_secrets IS NULL";
const MYSQL_REQUIRE: &str = "ALTER TABLE public_domain_acme_policies
    MODIFY COLUMN issue_options TEXT NOT NULL, MODIFY COLUMN sealed_secrets TEXT NOT NULL";

pub(super) async fn run(
    connection: &mut MaintenanceConnection,
    backend: Backend,
    source_signature: &str,
    step: MigrationStep,
) -> Result<()> {
    match (&*connection, backend) {
        (MaintenanceConnection::Postgres(_), Backend::Postgres) => (),
        (MaintenanceConnection::Mysql(_), Backend::Mysql) => {
            // MySQL 的结构变更会隐式提交，必须在第一条 DDL 前持久化升级标记。
            let session = &mut connection.session();
            super::mark_mysql(session, source_signature).await?;
            if matches!(step, MigrationStep::LegacyToCurrent) {
                mysql_providers(session).await?;
                mysql_policies(session).await?;
            }
            let install_security_index = !matches!(
                step,
                MigrationStep::LegacyToCurrent
                    | MigrationStep::V004ToCurrent
                    | MigrationStep::V005ToCurrent
                    | MigrationStep::V006ToCurrent
            );
            super::install_new(session, backend, install_security_index).await?;
            super::proxy_protocol::run(session, backend).await?;
            // MySQL 的 DDL 会隐式提交，结构扩展必须在业务事务开启前完成。
            super::v007::migrate(session, backend).await?;
        }
        _ => bail!("服务端数据库升级连接与驱动不匹配"),
    }

    let mut transaction = connection.begin(false).await?;
    let session = &mut transaction.session();
    if matches!(backend, Backend::Postgres) && matches!(step, MigrationStep::LegacyToCurrent) {
        postgres(session).await?;
    }
    if matches!(backend, Backend::Postgres) {
        let install_security_index = !matches!(
            step,
            MigrationStep::LegacyToCurrent
                | MigrationStep::V004ToCurrent
                | MigrationStep::V005ToCurrent
                | MigrationStep::V006ToCurrent
        );
        super::install_new(session, backend, install_security_index).await?;
    }
    if matches!(backend, Backend::Postgres) {
        super::proxy_protocol::run(session, backend).await?;
    }
    // 业务数据回填、结构复核和切换最终签名必须共同提交。
    super::finish(session, backend, source_signature, step).await?;
    transaction.commit().await.context("提交数据库升级失败")
}

async fn postgres(session: &mut MaintenanceSession<'_>) -> Result<()> {
    for table in ROUTE_TABLES {
        let sql = format!("ALTER TABLE {table} ALTER COLUMN provider DROP NOT NULL");
        session
            .statement(&sql)
            .await
            .with_context(|| format!("更新 PostgreSQL 表 {table} 的提供端约束失败"))?;
    }
    // 仅为历史行提供初值，新写入仍须显式指定策略和密封凭据。
    session
        .statement(POSTGRES_ADD)
        .await
        .context("扩展 PostgreSQL 签发策略失败")?;
    session
        .statement(POSTGRES_DROP_DEFAULTS)
        .await
        .context("移除 PostgreSQL 签发策略临时默认值失败")
}

async fn mysql_providers(session: &mut MaintenanceSession<'_>) -> Result<()> {
    for table in ROUTE_TABLES {
        let nullable = session
            .fetch_one(MYSQL_PROVIDER, &[table.into()])
            .await
            .with_context(|| format!("读取 MySQL 表 {table} 的提供端约束失败"))?
            .required_text(0)?;
        match nullable.as_str() {
            "YES" => continue,
            "NO" => {
                let sql = format!("ALTER TABLE {table} MODIFY COLUMN provider VARCHAR(36) NULL");
                session
                    .statement(&sql)
                    .await
                    .with_context(|| format!("更新 MySQL 表 {table} 的提供端约束失败"))?;
            }
            _ => bail!("MySQL 表 {table} 的提供端约束无效"),
        }
    }
    Ok(())
}

async fn mysql_policies(session: &mut MaintenanceSession<'_>) -> Result<()> {
    // 原表共 14 列。三个新列在同一次 ALTER 中追加，只允许本升级产生的中间状态。
    let columns = session.fetch_all(MYSQL_POLICY_COLUMNS, &[]).await?;
    match columns.as_slice() {
        [] => session
            .statement(MYSQL_ADD)
            .await
            .context("扩展 MySQL 签发策略失败")?,
        [days, options, secrets] => {
            ensure!(
                days.required_text(0)? == "renew_before_days"
                    && days.required_text(1)? == "NO"
                    && options.required_text(0)? == "issue_options"
                    && secrets.required_text(0)? == "sealed_secrets",
                "MySQL 签发策略扩展列与升级步骤不匹配"
            );
            match (
                options.required_text(1)?.as_str(),
                secrets.required_text(1)?.as_str(),
            ) {
                ("NO", "NO") => return Ok(()),
                ("YES", "YES") => (),
                _ => bail!("MySQL 签发策略非空约束与升级步骤不匹配"),
            }
        }
        _ => bail!("MySQL 签发策略扩展列数与升级步骤不匹配"),
    }
    // 避免依赖 TEXT 默认表达式。重入时保留已填充的值，仅补齐空列。
    session
        .statement(MYSQL_FILL)
        .await
        .context("回填 MySQL 签发策略失败")?;
    session
        .statement(MYSQL_REQUIRE)
        .await
        .context("设置 MySQL 签发策略非空约束失败")
}
