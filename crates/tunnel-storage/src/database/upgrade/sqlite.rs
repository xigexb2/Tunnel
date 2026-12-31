//! 仅对已就绪的 v0.0.1-v0.0.3 原库执行 SQLite 原子升级，全程保持外键检查开启。

use super::MigrationStep;
use crate::{
    Backend,
    database::{
        connection::{Bind, MaintenanceConnection, MaintenanceSession, RuntimeConnection},
        format,
    },
};
use anyhow::{Context, Result, bail, ensure};
use sqlx::Connection;

const ROUTE_TABLES: [&str; 3] = ["native_routes", "native_route_backends", "public_routes"];
const PROVIDER_COLUMN: &str = "provider VARCHAR(36) NOT NULL";

const COPY_POLICIES: &str = "INSERT INTO public_domain_acme_policies
    (host,owner,enabled,provider,email,sealed_credentials,revision,
     next_attempt_at,last_attempt_at,last_success_at,failure_count,last_error,claim_id,running_until,
     renew_before_days,issue_options,sealed_secrets)
    SELECT host,owner,enabled,provider,email,sealed_credentials,revision,
           next_attempt_at,last_attempt_at,last_success_at,failure_count,last_error,claim_id,running_until,
           10,'{}','' FROM tunnel_v003_acme_policies";

pub(super) async fn run(
    connection: &mut MaintenanceConnection,
    source_signature: &str,
    step: MigrationStep,
) -> Result<()> {
    let MaintenanceConnection::Sqlite(sqlite) = connection else {
        bail!("SQLite 升级要求使用 SQLite 维护连接");
    };
    let mut transaction = sqlite
        .begin_with("BEGIN EXCLUSIVE")
        .await
        .context("无法取得 SQLite 升级写锁")?;
    let result = upgrade(
        &mut MaintenanceSession::Sqlite(&mut transaction),
        source_signature,
        step,
    )
    .await;
    if let Err(error) = result {
        transaction
            .rollback()
            .await
            .context("回滚 SQLite 升级失败")?;
        return Err(error);
    }
    transaction.commit().await.context("提交 SQLite 升级失败")
}

async fn upgrade(
    session: &mut MaintenanceSession<'_>,
    source_signature: &str,
    step: MigrationStep,
) -> Result<()> {
    // 取得写锁后再次核对版本与恢复状态，防止检查和实际执行之间发生变化。
    let source = session.schema_format().await?;
    ensure!(
        matches!(source, Some((signature, 1)) if signature == source_signature),
        "SQLite 仅支持从已登记的历史数据库升级，拒绝未知格式或降级"
    );
    session.verify_recovery_idle().await?;
    ensure!(
        session.flag("PRAGMA foreign_keys", None).await?,
        "SQLite 升级要求启用外键"
    );
    check_foreign_keys(session).await?;

    if matches!(step, MigrationStep::LegacyToCurrent) {
        relax_route_providers(session).await?;
        rebuild_policies(session).await?;
    }
    super::proxy_protocol::run(session, Backend::Sqlite).await?;
    let install_security_index = !matches!(
        step,
        MigrationStep::LegacyToCurrent
            | MigrationStep::V004ToCurrent
            | MigrationStep::V005ToCurrent
            | MigrationStep::V006ToCurrent
    );
    super::install_new(session, Backend::Sqlite, install_security_index).await?;
    super::finish(session, Backend::Sqlite, source_signature, step).await?;

    // 数据、约束、索引和签名都在同一事务中验证。任何异常均退回原始结构。
    check_foreign_keys(session).await?;
    let result = session
        .fetch_one("PRAGMA integrity_check(1)", &[])
        .await?
        .required_text(0)?;
    ensure!(result == "ok", "SQLite 升级完整性检查失败");
    Ok(())
}

/// SQLite 没有 ALTER COLUMN。通过受校验的 sqlite_schema 原地更新约束，避免重建父表触发级联删除。
async fn relax_route_providers(session: &mut MaintenanceSession<'_>) -> Result<()> {
    let mut updates = Vec::with_capacity(ROUTE_TABLES.len());
    for table in ROUTE_TABLES {
        let row = session
            .fetch_one(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                &[table.into()],
            )
            .await
            .with_context(|| format!("读取 SQLite 路由表 {table} 定义失败"))?;
        let original = row.required_text(0)?;
        let updated = nullable_provider_definition(table, &original)?;
        updates.push((table, original, updated));
    }
    session.statement("PRAGMA writable_schema=ON").await?;
    let result = async {
        for (table, original, updated) in &updates {
            let changed = session
                .execute(
                    "UPDATE sqlite_master SET sql=? WHERE type='table' AND name=? AND sql=?",
                    &[
                        Bind::Text(Some(updated)),
                        Bind::Text(Some(table)),
                        Bind::Text(Some(original)),
                    ],
                )
                .await?;
            ensure!(changed == 1, "更新 SQLite 路由表 {table} 定义失败");
        }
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

fn nullable_provider_definition(table: &str, original: &str) -> Result<String> {
    let lower = original.to_ascii_lowercase();
    let needle = PROVIDER_COLUMN.to_ascii_lowercase();
    let mut matches = lower.match_indices(&needle);
    let (start, _) = matches
        .next()
        .with_context(|| format!("SQLite 路由表 {table} 的 provider 约束与旧版不符"))?;
    ensure!(
        matches.next().is_none(),
        "SQLite 路由表 {table} 的 provider 约束与旧版不符"
    );
    let end = start + PROVIDER_COLUMN.len();
    let mut updated = String::with_capacity(original.len() - " NOT NULL".len());
    updated.push_str(&original[..start]);
    updated.push_str("provider VARCHAR(36)");
    updated.push_str(&original[end..]);
    Ok(updated)
}

async fn check_foreign_keys(session: &mut MaintenanceSession<'_>) -> Result<()> {
    ensure!(
        session
            .fetch_optional("PRAGMA foreign_key_check", &[])
            .await?
            .is_none(),
        "SQLite 升级发现外键不一致"
    );
    Ok(())
}

async fn rebuild_policies(session: &mut MaintenanceSession<'_>) -> Result<()> {
    // 原版策略表没有被其他表引用。拒绝额外依赖，避免重命名后级联删除非预期数据。
    let dependency = session
        .fetch_optional(
            "SELECT 1 FROM sqlite_schema AS s JOIN pragma_foreign_key_list(s.name) AS f
             WHERE s.type='table' AND f.[table]='public_domain_acme_policies' COLLATE NOCASE LIMIT 1",
            &[],
        )
        .await?;
    ensure!(dependency.is_none(), "原 ACME 策略表存在不支持的外键引用");
    // SQLite 重命名表时会同时改写引用该表的视图和触发器，不能在随后删表时静默丢弃。
    let extension = session
        .fetch_optional(
            "SELECT 1 FROM sqlite_schema WHERE
             (type IN ('view','trigger') AND instr(lower(sql),'public_domain_acme_policies')>0)
             OR (type='index' AND tbl_name='public_domain_acme_policies' AND sql IS NOT NULL
                 AND name<>'public_domain_acme_due') LIMIT 1",
            &[],
        )
        .await?;
    ensure!(
        extension.is_none(),
        "原 ACME 策略表存在额外的视图、触发器或索引"
    );
    let columns = session
        .fetch_one(
            "SELECT count(*) FROM pragma_table_xinfo('public_domain_acme_policies')",
            &[],
        )
        .await?
        .required_number(0)?;
    ensure!(columns == 14, "原 ACME 策略表列数与 v0.0.1-v0.0.3 不符");
    let ddl = format::tables()
        .find(|sql| sql.starts_with("CREATE TABLE IF NOT EXISTS public_domain_acme_policies ("))
        .context("当前格式缺少 ACME 策略表定义")?;
    let expected = session
        .fetch_one("SELECT count(*) FROM public_domain_acme_policies", &[])
        .await?
        .required_number(0)?;
    session
        .statement("ALTER TABLE public_domain_acme_policies RENAME TO tunnel_v003_acme_policies")
        .await?;
    session.statement(ddl).await?;
    let copied = session.execute(COPY_POLICIES, &[]).await?;
    ensure!(
        copied == u64::try_from(expected)?,
        "SQLite 升级时 ACME 策略数量不一致"
    );
    session
        .statement("DROP TABLE tunnel_v003_acme_policies")
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::nullable_provider_definition;

    #[test]
    fn only_the_legacy_provider_constraint_is_relaxed() {
        let original = "CREATE TABLE native_routes (provider VARCHAR(36) NOT NULL, target TEXT)";
        assert_eq!(
            nullable_provider_definition("native_routes", original).expect("应转换旧定义"),
            "CREATE TABLE native_routes (provider VARCHAR(36), target TEXT)"
        );
        assert_eq!(
            nullable_provider_definition(
                "native_routes",
                "CREATE TABLE native_routes (PROVIDER varchar(36) not null, target TEXT)"
            )
            .expect("应兼容 SQL 导入后的大小写"),
            "CREATE TABLE native_routes (provider VARCHAR(36), target TEXT)"
        );
    }

    #[test]
    fn unexpected_provider_definition_is_rejected() {
        assert!(
            nullable_provider_definition("native_routes", "CREATE TABLE t (provider TEXT)")
                .is_err()
        );
        assert!(
            nullable_provider_definition(
                "native_routes",
                "CREATE TABLE t (provider VARCHAR(36) NOT NULL, provider VARCHAR(36) NOT NULL)"
            )
            .is_err()
        );
    }
}
