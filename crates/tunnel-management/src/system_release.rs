//! 从服务端查询 GitHub 最新稳定发布，避免浏览器直接访问外部站点。

use crate::{Api, ApiError, DownloadProxies, accounts};
use axum::http::StatusCode;
use axum::{
    Extension, Json, Router,
    extract::{Query, State as AppState},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tunnel_geox::Fetcher;
use tunnel_session::State;

const RELEASE_URL: &str = "https://api.github.com/repos/xigexb2/Tunnel/releases/latest";
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(300);

static RELEASE_CACHE: LazyLock<Mutex<Option<CachedRelease>>> = LazyLock::new(|| Mutex::new(None));

#[derive(Clone, Deserialize)]
struct GithubRelease {
    tag_name: String,
    name: Option<String>,
    html_url: String,
}

#[derive(Clone)]
struct CachedRelease {
    value: GithubRelease,
    fetched_at: Instant,
}

#[derive(Deserialize)]
struct ReleaseQuery {
    force: Option<bool>,
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route(
        "/api/v1/system/latest-release",
        axum::routing::get(latest_release),
    )
}

async fn latest_release(
    AppState(state): AppState<Arc<State>>,
    Extension(proxies): Extension<DownloadProxies>,
    headers: axum::http::HeaderMap,
    Query(query): Query<ReleaseQuery>,
) -> Api {
    accounts::session_account(&state, &headers).await?;
    let force = query.force.unwrap_or(false);
    let mut cache = RELEASE_CACHE.lock().await;
    if !force
        && let Some(entry) = cache.as_ref()
        && entry.fetched_at.elapsed() < CACHE_TTL
    {
        return Ok(Json(release_json(&entry.value)));
    }
    let bytes = proxies
        .fetch_with_fallback(RELEASE_URL, MAX_RESPONSE_BYTES, validate_json)
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "无法访问 GitHub，请检查和配置代理后重试",
            )
        })?;
    let release: GithubRelease = serde_json::from_slice(&bytes).map_err(|_| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "更新服务返回的数据格式有误",
        )
    })?;
    if release.tag_name.trim().is_empty() || !trusted_release_url(&release.html_url) {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "更新服务返回的版本信息无效",
        ));
    }
    *cache = Some(CachedRelease {
        value: release.clone(),
        fetched_at: Instant::now(),
    });
    Ok(Json(release_json(&release)))
}

fn release_json(release: &GithubRelease) -> serde_json::Value {
    json!({
        "tag_name": release.tag_name,
        "name": release.name.as_deref().filter(|value| !value.trim().is_empty()),
        "html_url": release.html_url,
    })
}

fn validate_json(bytes: &[u8]) -> anyhow::Result<()> {
    serde_json::from_slice::<GithubRelease>(bytes)?;
    Ok(())
}

fn trusted_release_url(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str() == Some("github.com")
        && url.username().is_empty()
        && url.password().is_none()
        && url.path().starts_with("/xigexb2/Tunnel/releases/")
        && url.query().is_none()
        && url.fragment().is_none()
}
