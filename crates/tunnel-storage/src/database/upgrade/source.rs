//! 通过正式版签名与真实目录双重确认源结构，拒绝未知库和未登记的中间格式。

use super::{
    Catalog, MaintenanceSession, MigrationStep, TARGET_NEW_TABLES, V004_NEW_TABLES,
    V005_NEW_TABLES, V006_NEW_TABLES, format, indexes, table_definition, v007,
};
use crate::{Backend, database::runtime_state};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

const ROUTES: [&str; 3] = ["native_routes", "native_route_backends", "public_routes"];
const POLICIES: &str = "public_domain_acme_policies";

/// 只有带本次升级专用签名的 MySQL 才可接受按执行顺序产生的中间状态。
pub(super) async fn validate(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    resume: bool,
    step: MigrationStep,
) -> Result<()> {
    let catalog = Catalog::read(session, backend).await?;
    catalog.validate(format::DDL, true)?;
    if matches!(
        step,
        MigrationStep::V008ToCurrent | MigrationStep::V009ToCurrent
    ) {
        // v0.0.8 与 v0.0.9 的表结构已经完成历史迁移，只核对表目录和已有索引。
        // v0.0.9 缺少的安全组顺序索引由当前升级步骤创建，不能在升级前校验它。
        validate_current_catalog(session, backend, &catalog, step).await?;
        return Ok(());
    }
    let mut expected = BTreeSet::from(["tunnel_schema"]);
    let mut changed = BTreeMap::new();
    let mut added = Vec::new();
    for ddl in format::tables() {
        let (name, _) = table_definition(ddl)?;
        expected.insert(name);
        if target_new_tables(step).contains(&name) {
            added.push((name, ddl));
        } else if v007::changed_table(name)
            || (matches!(step, MigrationStep::LegacyToCurrent)
                && (name == POLICIES || ROUTES.contains(&name)))
        {
            changed.insert(name, ddl);
        } else {
            catalog.validate(&runtime_state::table_ddl(backend, ddl), true)?;
        }
    }
    ensure!(
        added.len() == target_new_tables(step).len(),
        "升级目标表清单与当前版本不匹配"
    );
    for name in catalog.tables() {
        ensure!(expected.contains(name), "升级源库存在未知表 {name}");
    }

    let mut can_resume = if matches!(step, MigrationStep::LegacyToCurrent) {
        validate_changed(
            &catalog,
            &changed,
            resume,
            matches!(step, MigrationStep::LegacyToCurrent),
        )?
    } else {
        // v0.0.4 已完成旧路由和 ACME 结构迁移，不允许再次执行历史变更。
        ensure!(
            changed.keys().all(|name| v007::changed_table(name)),
            "v0.0.4 源结构包含不应重复迁移的旧表"
        );
        resume
    };
    validate_v007_changed(&catalog, &changed)?;
    for (name, ddl) in added {
        if !catalog.contains(name) {
            can_resume = false;
            continue;
        }
        ensure!(can_resume, "升级源库存在非预期表 {name}");
        catalog.validate(ddl, true)?;
        // 所有业务变更与最终签名原子提交，中断时新增表不应包含任何记录。
        let sql = format!("SELECT 1 FROM {name} LIMIT 1");
        ensure!(
            session.fetch_optional(&sql, &[]).await?.is_none(),
            "升级未完成但新增表 {name} 已含数据"
        );
    }
    for statement in format::index_statements() {
        let table = statement
            .split_once(" ON ")
            .and_then(|(_, index)| index.split_once('('))
            .context("内置索引缺少目标表")?
            .0;
        if !target_new_tables(step).contains(&table) && !skip_source_index(step, statement) {
            indexes::validate(session, backend, statement).await?;
        }
    }
    Ok(())
}

async fn validate_current_catalog(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    catalog: &Catalog,
    step: MigrationStep,
) -> Result<()> {
    let expected = format::tables()
        .map(|ddl| table_definition(ddl).map(|(name, _)| name))
        .collect::<Result<BTreeSet<_>>>()?;
    for name in catalog.tables() {
        ensure!(
            name == "tunnel_schema" || expected.contains(name),
            "升级源库存在未知表 {name}"
        );
    }
    for ddl in format::tables() {
        catalog.validate(&runtime_state::table_ddl(backend, ddl), true)?;
    }
    for statement in format::index_statements() {
        if !skip_source_index(step, statement) {
            indexes::validate(session, backend, statement).await?;
        }
    }
    Ok(())
}

fn validate_v007_changed(catalog: &Catalog, changed: &BTreeMap<&str, &str>) -> Result<()> {
    for (name, ddl) in changed {
        if !v007::changed_table(name) || *name == "ingress_security_client_bindings" {
            continue;
        }
        if !catalog.contains(name) {
            continue;
        }
        let legacy = v007::legacy_definition(name).context("缺少历史表定义")?;
        let valid = catalog.validate(legacy, true).is_ok()
            || v007::legacy_alternatives(name)
                .iter()
                .any(|candidate| catalog.validate(candidate, true).is_ok());
        ensure!(
            valid,
            "升级源库表 {name} 结构与历史格式不匹配（当前目标: {ddl}）"
        );
    }
    Ok(())
}

fn target_new_tables(step: MigrationStep) -> &'static [&'static str] {
    match step {
        MigrationStep::LegacyToCurrent => &TARGET_NEW_TABLES,
        MigrationStep::V004ToCurrent => V004_NEW_TABLES.as_slice(),
        MigrationStep::V005ToCurrent => V005_NEW_TABLES.as_slice(),
        MigrationStep::V006ToCurrent => V006_NEW_TABLES.as_slice(),
        MigrationStep::V007ToCurrent
        | MigrationStep::V008ToCurrent
        | MigrationStep::V009ToCurrent => &[],
    }
}

fn target_new_indexes(_step: MigrationStep) -> &'static [&'static str] {
    &[super::indexes::SECURITY]
}

fn skip_source_index(step: MigrationStep, statement: &str) -> bool {
    if target_new_indexes(step)
        .iter()
        .any(|target| target.trim_end_matches(';') == statement)
    {
        return true;
    }
    matches!(
        step,
        MigrationStep::LegacyToCurrent
            | MigrationStep::V004ToCurrent
            | MigrationStep::V005ToCurrent
            | MigrationStep::V006ToCurrent
            | MigrationStep::V007ToCurrent
    ) && (statement.contains("configuration_events_pending")
        || statement.contains("configuration_events_operation_phase"))
}

/// MySQL 依次放宽三张路由表，再追加 ACME 列、补齐数据和收紧约束。
/// 遇到首个未完成步骤后，后续表必须仍保持旧版原样。
fn validate_changed(
    catalog: &Catalog,
    changed: &BTreeMap<&str, &str>,
    mut resume: bool,
    legacy_source: bool,
) -> Result<bool> {
    for name in ROUTES {
        let ddl = changed.get(name).context("缺少路由表定义")?;
        if legacy_source {
            continue;
        }
        if resume && catalog.validate(ddl, true).is_ok() {
            continue;
        }
        resume = false;
        let old = ddl.replace("provider VARCHAR(36),", "provider VARCHAR(36) NOT NULL,");
        ensure!(old != *ddl, "路由表 {name} 升级列定义异常");
        catalog.validate(&old, true)?;
    }
    let ddl = changed.get(POLICIES).context("缺少签发策略表定义")?;
    if resume {
        if catalog.validate(ddl, true).is_ok() {
            return Ok(true);
        }
        let pending = ddl.replace(
            "issue_options TEXT NOT NULL, sealed_secrets TEXT NOT NULL,",
            "issue_options TEXT, sealed_secrets TEXT,",
        );
        if catalog.validate(&pending, true).is_ok() {
            return Ok(false);
        }
    }
    let start = ddl
        .find("renew_before_days BIGINT")
        .context("签发策略缺少新增列")?;
    let end = ddl
        .find("FOREIGN KEY(host,owner)")
        .context("签发策略缺少外键")?;
    ensure!(start < end, "签发策略升级列顺序异常");
    let old = format!("{}{}", &ddl[..start], &ddl[end..]);
    catalog.validate(&old, true)?;
    Ok(false)
}
