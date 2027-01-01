//! WAF 规则库的运行时编译、缓存和代际切换。

use anyhow::{Context, Result};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tunnel_storage::PublicRoute;
use tunnel_waf::{Limits, RuleSet, WafCatalog, WafMode};

use super::{State, WafEngine};

const MAX_CACHED_ENGINES: usize = 1024;
static NEXT_CACHE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// 按作用域保存已编译引擎和插入序号，查找路径直接命中哈希键。
pub(crate) struct CachedEngine {
    pub(crate) engine: Arc<WafEngine>,
    sequence: u64,
}

/// 按公网业务作用域取得主进程内 WAF 引擎。
pub(super) async fn engine_for_route(
    state: &State,
    route: &PublicRoute,
) -> Result<Option<Arc<WafEngine>>> {
    loop {
        // 先读取轻量元数据命中缓存。缓存未命中时，再确认完整快照仍处于同一
        // revision，避免规则替换恰好发生在开关读取和规则组合之间时漏检或误检。
        let (revision, enabled) = route_metadata(state, route);
        if !enabled {
            return Ok(None);
        }
        let key = format!(
            "route:{}:{}:{}:{}:{:?}",
            route.id, route.revision, route.config.provider, revision, route.config.waf_enabled
        );
        if let Some(engine) = cached(state, &key) {
            return Ok(Some(engine));
        }
        let (snapshot_revision, mode, limits, seclang) = route_snapshot(state, route);
        if snapshot_revision != revision {
            continue;
        }
        let Some(seclang) = seclang else {
            return Ok(None);
        };
        let engine = compile_async(
            Arc::clone(&state.waf_compile_gate),
            state.waf_data_dir.clone(),
            mode,
            limits,
            seclang,
        )
        .await?;
        if state.waf_revision.load(Ordering::Acquire) != revision {
            // 编译期间策略可能被替换，丢弃旧代次引擎并重新读取，避免请求
            // 在规则已经关闭或替换后短暂使用过期策略。
            continue;
        }
        cache_if_current(state, key, revision, Arc::clone(&engine));
        return Ok(Some(engine));
    }
}

/// 按管理 Web 作用域取得主进程内 WAF 引擎。
pub(super) async fn engine_for_management(state: &State) -> Result<Option<Arc<WafEngine>>> {
    loop {
        let (revision, enabled) = management_metadata(state);
        if !enabled {
            return Ok(None);
        }
        let key = format!("management:{revision}");
        if let Some(engine) = cached(state, &key) {
            return Ok(Some(engine));
        }
        let (snapshot_revision, mode, limits, seclang) = management_snapshot(state);
        if snapshot_revision != revision {
            continue;
        }
        let Some(seclang) = seclang else {
            return Ok(None);
        };
        let engine = compile_async(
            Arc::clone(&state.waf_compile_gate),
            state.waf_data_dir.clone(),
            mode,
            limits,
            seclang,
        )
        .await?;
        if state.waf_revision.load(Ordering::Acquire) != revision {
            continue;
        }
        cache_if_current(state, key, revision, Arc::clone(&engine));
        return Ok(Some(engine));
    }
}

/// 在持久化前验证所有启用规则能够进入当前 Rust 引擎。
pub(super) async fn validate_catalog(state: &State, catalog: &WafCatalog) -> Result<()> {
    catalog.validate()?;
    for seclang in catalog.validation_seclang()? {
        compile_async(
            Arc::clone(&state.waf_compile_gate),
            state.waf_data_dir.clone(),
            catalog.mode,
            catalog.limits.clone(),
            RuleSet::unnamed(seclang),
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
    // 写锁覆盖规则替换、缓存清理和代次推进，快照读取不会得到新规则配旧代次，
    // 也不会在代次推进后短暂命中旧引擎。
    *current = catalog;
    state
        .waf_engines
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    state.waf_revision.fetch_add(1, Ordering::AcqRel);
    drop(current);
    Ok(())
}

fn cached(state: &State, key: &str) -> Option<Arc<WafEngine>> {
    state
        .waf_engines
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(key)
        .map(|entry| Arc::clone(&entry.engine))
}

fn route_snapshot(state: &State, route: &PublicRoute) -> (u64, WafMode, Limits, Option<RuleSet>) {
    loop {
        let before = state.waf_revision.load(Ordering::Acquire);
        let (mode, limits, seclang) = {
            let catalog = state
                .waf_catalog
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                catalog.mode,
                catalog.limits.clone(),
                catalog.route_rules_with_endpoints(
                    &route.config.provider,
                    &route.id,
                    route.config.ingress_endpoints.iter().map(String::as_str),
                    route.config.waf_enabled,
                ),
            )
        };
        let after = state.waf_revision.load(Ordering::Acquire);
        if before == after {
            return (after, mode, limits, seclang);
        }
        std::thread::yield_now();
    }
}

fn route_metadata(state: &State, route: &PublicRoute) -> (u64, bool) {
    loop {
        let before = state.waf_revision.load(Ordering::Acquire);
        let enabled = {
            let catalog = state
                .waf_catalog
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            catalog.route_enabled(&route.config.provider, &route.id, route.config.waf_enabled)
        };
        let after = state.waf_revision.load(Ordering::Acquire);
        if before == after {
            return (after, enabled);
        }
        std::thread::yield_now();
    }
}

fn management_metadata(state: &State) -> (u64, bool) {
    loop {
        let before = state.waf_revision.load(Ordering::Acquire);
        let enabled = state
            .waf_catalog
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .management_enabled;
        let after = state.waf_revision.load(Ordering::Acquire);
        if before == after {
            return (after, enabled);
        }
        std::thread::yield_now();
    }
}

fn management_snapshot(state: &State) -> (u64, WafMode, Limits, Option<RuleSet>) {
    loop {
        let before = state.waf_revision.load(Ordering::Acquire);
        let (mode, limits, seclang) = {
            let catalog = state
                .waf_catalog
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                catalog.mode,
                catalog.limits.clone(),
                catalog.management_rules(),
            )
        };
        let after = state.waf_revision.load(Ordering::Acquire);
        if before == after {
            return (after, mode, limits, seclang);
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
    if state.waf_revision.load(Ordering::Acquire) != revision {
        return;
    }
    let sequence = NEXT_CACHE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    engines.insert(key, CachedEngine { engine, sequence });
    while engines.len() > MAX_CACHED_ENGINES {
        let Some(oldest) = engines
            .keys()
            .filter_map(|key| engines.get(key).map(|entry| (entry.sequence, key)))
            .min_by_key(|(sequence, _)| *sequence)
            .map(|(_, key)| key.clone())
        else {
            break;
        };
        engines.remove(&oldest);
    }
}

async fn compile_async(
    gate: Arc<tokio::sync::Semaphore>,
    data_dir: Option<PathBuf>,
    mode: WafMode,
    limits: Limits,
    seclang: RuleSet,
) -> Result<Arc<WafEngine>> {
    let permit = gate
        .acquire_owned()
        .await
        .context("WAF 编译并发闸门已关闭")?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        compile(data_dir, mode, limits, seclang)
    })
    .await
    .context("WAF 编译任务异常退出")?
}

fn compile(
    data_dir: Option<PathBuf>,
    mode: WafMode,
    limits: Limits,
    seclang: RuleSet,
) -> Result<Arc<WafEngine>> {
    Ok(Arc::new(seclang.compile(
        mode,
        limits,
        data_dir.as_deref(),
    )?))
}
