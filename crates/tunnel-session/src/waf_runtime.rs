//! WAF 规则库的运行时编译、缓存和代际切换。

use anyhow::{Context, Result};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};
use tunnel_storage::PublicRoute;
use tunnel_waf::{Engine, WafCatalog};

use super::{State, WafEngine};

const MAX_CACHED_ENGINES: usize = 1024;

/// 按公网业务作用域取得主进程内 WAF 引擎。
pub(super) async fn engine_for_route(
    state: &State,
    route: &PublicRoute,
) -> Result<Option<Arc<WafEngine>>> {
    let (revision, catalog) = catalog_snapshot(state);
    let Some(seclang) =
        catalog.route_seclang(&route.config.provider, &route.id, route.config.waf_enabled)
    else {
        return Ok(None);
    };
    let key = format!(
        "route:{}:{}:{}:{}:{:?}",
        route.id, route.revision, route.config.provider, revision, route.config.waf_enabled
    );
    if let Some(engine) = cached(state, &key) {
        return Ok(Some(engine));
    }
    let engine = compile_async(
        Arc::clone(&state.waf_compile_gate),
        state.waf_data_dir.clone(),
        catalog,
        seclang,
    )
    .await?;
    cache_if_current(state, key, revision, Arc::clone(&engine));
    Ok(Some(engine))
}

/// 按管理 Web 作用域取得主进程内 WAF 引擎。
pub(super) async fn engine_for_management(state: &State) -> Result<Option<Arc<WafEngine>>> {
    let (revision, catalog) = catalog_snapshot(state);
    let Some(seclang) = catalog.management_seclang() else {
        return Ok(None);
    };
    let key = format!("management:{revision}");
    if let Some(engine) = cached(state, &key) {
        return Ok(Some(engine));
    }
    let engine = compile_async(
        Arc::clone(&state.waf_compile_gate),
        state.waf_data_dir.clone(),
        catalog,
        seclang,
    )
    .await?;
    cache_if_current(state, key, revision, Arc::clone(&engine));
    Ok(Some(engine))
}

/// 在持久化前验证所有启用规则能够进入当前 Rust 引擎。
pub(super) async fn validate_catalog(state: &State, catalog: &WafCatalog) -> Result<()> {
    catalog.validate()?;
    for seclang in catalog.validation_seclang() {
        compile_async(
            Arc::clone(&state.waf_compile_gate),
            state.waf_data_dir.clone(),
            catalog.clone(),
            seclang,
        )
        .await?;
    }
    Ok(())
}

/// 替换规则库并使旧代缓存不可见。
pub(super) fn replace_catalog(state: &State, catalog: WafCatalog) -> Result<()> {
    catalog.validate()?;
    let mut current = state
        .waf_catalog
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // 在同一把规则库写锁内推进代次，快照读取不会得到新规则配旧代次。
    state.waf_revision.fetch_add(1, Ordering::AcqRel);
    *current = catalog;
    drop(current);
    state
        .waf_engines
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    Ok(())
}

fn cached(state: &State, key: &str) -> Option<Arc<WafEngine>> {
    state
        .waf_engines
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(key)
        .cloned()
}

fn catalog_snapshot(state: &State) -> (u64, WafCatalog) {
    loop {
        let before = state.waf_revision.load(Ordering::Acquire);
        let catalog = state
            .waf_catalog
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let after = state.waf_revision.load(Ordering::Acquire);
        if before == after {
            return (after, catalog);
        }
        std::thread::yield_now();
    }
}

fn cache_if_current(state: &State, key: String, revision: u64, engine: Arc<WafEngine>) {
    if state.waf_revision.load(Ordering::Acquire) != revision {
        return;
    }
    let mut engines = state
        .waf_engines
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if engines.len() >= MAX_CACHED_ENGINES {
        // HashMap 没有访问顺序，达到上限时任意淘汰一个派生缓存项。
        if let Some(evicted) = engines.keys().next().cloned() {
            engines.remove(&evicted);
        }
    }
    engines.insert(key, engine);
}

async fn compile_async(
    gate: Arc<tokio::sync::Semaphore>,
    data_dir: Option<PathBuf>,
    catalog: WafCatalog,
    seclang: String,
) -> Result<Arc<WafEngine>> {
    let permit = gate
        .acquire_owned()
        .await
        .context("WAF 编译并发闸门已关闭")?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        compile(data_dir, catalog, seclang)
    })
    .await
    .context("WAF 编译任务异常退出")?
}

fn compile(
    data_dir: Option<PathBuf>,
    catalog: WafCatalog,
    seclang: String,
) -> Result<Arc<WafEngine>> {
    let engine = match data_dir.as_deref() {
        Some(path) => {
            Engine::new_with_data_dir(catalog.mode, catalog.limits.clone(), seclang, path)?
        }
        None => Engine::new(catalog.mode, catalog.limits.clone(), seclang)?,
    };
    Ok(Arc::new(engine))
}
