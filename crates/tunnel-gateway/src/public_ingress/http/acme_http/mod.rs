//! HTTP-01 仅在签发任务存活期间为精确域名公开对应的挑战文件。

use super::{ProxyResponse, error_response};
use anyhow::{Context, Result, ensure};
use cap_std::fs::Dir;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Response, StatusCode, Uri,
    body::Bytes,
    header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue},
};
use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    task::spawn_blocking,
    time::timeout,
};
use tunnel_storage::normalize_public_host;

mod directory;
mod listener;
pub(crate) use listener::WebListener;
pub use listener::can_share_web;

const PREFIX: &str = "/.well-known/acme-challenge/";
static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Mutex::default);
static REGISTRATIONS: Semaphore = Semaphore::const_new(32);
static REQUESTS: Semaphore = Semaphore::const_new(256);
static READS: Semaphore = Semaphore::const_new(16);

#[derive(Default)]
struct Registry {
    entries: Vec<Arc<Entry>>,
    listeners: listener::Listeners,
}

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Entry {
    hosts: HashSet<String>,
    root: Dir,
    _permit: SemaphorePermit<'static>,
}

/// 持有本次签发的注册记录。任务完成或取消时自动撤销，最后一个任务释放临时端口。
#[must_use]
pub struct Guard(Arc<Entry>);

impl Drop for Guard {
    fn drop(&mut self) {
        let mut state = registry();
        state.entries.retain(|entry| !Arc::ptr_eq(entry, &self.0));
        if state.entries.is_empty() {
            drop(state.listeners.stop());
        }
    }
}

/// 将单个明确域名绑定到本次签发的独立目录。
pub async fn register(host: &str, webroot: &Path) -> Result<Guard> {
    register_names(host, &[], webroot).await
}

/// 每张证书的主域名及最多 99 个附加域名共用一个目录句柄，全部校验通过后一次登记。
/// 每次签发独立注册，允许不同任务同时处理同域名上的不同挑战。
pub async fn register_names(
    host: &str,
    additional_domains: &[String],
    webroot: &Path,
) -> Result<Guard> {
    ensure!(
        additional_domains.len() < 100,
        "HTTP-01 每个订单最多 100 个域名"
    );
    let mut hosts = HashSet::with_capacity(1 + additional_domains.len());
    for name in std::iter::once(host).chain(additional_domains.iter().map(String::as_str)) {
        let name = normalize_public_host(name)?;
        ensure!(
            name.rsplit_once('.')
                .is_some_and(|(_, suffix)| suffix.bytes().any(|b| b.is_ascii_alphabetic())),
            "HTTP-01 需要明确的完整域名"
        );
        ensure!(hosts.insert(name), "HTTP-01 订单包含重复域名");
    }
    // 打开目录和已撤销任务的在途读取同样计入上限，避免在阻塞池积压文件句柄。
    let permit = REGISTRATIONS
        .try_acquire()
        .context("HTTP-01 并发任务已满")?;
    let path = webroot.to_owned();
    let entry = spawn_blocking(move || {
        directory::open(&path).map(|root| {
            Arc::new(Entry {
                hosts,
                root,
                _permit: permit,
            })
        })
    })
    .await?
    .context("打开 HTTP-01 独立校验目录")?;
    let mut state = registry();
    state.listeners.ensure_available()?;
    state.entries.push(entry.clone());
    Ok(Guard(entry))
}

/// 未注册域名及普通业务路径沿用原路由。挑战路径直接检查原始 URI，禁止解码后查找。
pub(super) async fn respond(host: &str, method: &Method, uri: &Uri) -> Option<ProxyResponse> {
    let token = uri.path().strip_prefix(PREFIX)?;
    let entries: Vec<_> = registry()
        .entries
        .iter()
        .filter(|entry| entry.hosts.contains(host))
        .cloned()
        .collect();
    if entries.is_empty() {
        return None;
    }
    if method != Method::GET || uri.query().is_some() || !directory::valid_token(token) {
        return Some(error_response(StatusCode::NOT_FOUND));
    }
    // 多域名订单可以并发到达，为短时突发保留有限排队空间，限制同时打开的文件数。
    let Ok(_request) = REQUESTS.try_acquire() else {
        return Some(error_response(StatusCode::SERVICE_UNAVAILABLE));
    };
    let Ok(Ok(permit)) = timeout(Duration::from_secs(2), READS.acquire()).await else {
        return Some(error_response(StatusCode::SERVICE_UNAVAILABLE));
    };
    let token = token.to_owned();
    let result = spawn_blocking(move || {
        let _permit = permit;
        entries.into_iter().find_map(|entry| {
            let bytes = directory::read(&entry.root, &token)?;
            // 读盘期间签发任务可能已撤销，不能将旧目录的记录交给下一次签发。
            registry()
                .entries
                .iter()
                .any(|current| Arc::ptr_eq(current, &entry))
                .then_some(bytes)
        })
    })
    .await;
    let Ok(Some(bytes)) = result else {
        return Some(error_response(StatusCode::NOT_FOUND));
    };
    let mut response = Response::new(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Some(response)
}
