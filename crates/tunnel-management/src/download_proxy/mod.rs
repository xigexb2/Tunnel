mod download;
mod model;
mod settings;
mod store;
mod transport;

pub use store::DownloadProxies;

use crate::{Api, ApiError, accounts, projects, write_guard};
use axum::extract::{DefaultBodyLimit, Path, State as AppState};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use model::now;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_geox::GeoX;
use tunnel_session::State;
use uuid::Uuid;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/download-proxies",
            get(settings::list).post(settings::create),
        )
        .route(
            "/api/v1/download-proxies/import",
            post(settings::import).layer(DefaultBodyLimit::max(settings::MAX_IMPORT_WIRE_BYTES)),
        )
        .route("/api/v1/download-proxies/export", get(settings::export))
        .route(
            "/api/v1/download-proxies/{id}",
            put(settings::update).delete(settings::remove),
        )
        .route("/api/v1/download-proxies/{id}/test", post(test))
        .route("/api/v1/download-proxies/{id}/quality", post(quality))
}

async fn authorize(state: &State, headers: &HeaderMap, write: bool) -> Result<String, ApiError> {
    if write {
        write_guard(headers)?;
    }
    if projects::requested(headers)?.is_some() {
        return Err(ApiError(StatusCode::FORBIDDEN, "请在个人空间配置系统代理"));
    }
    let account = accounts::session_account(state, headers).await?;
    let account = accounts::check_permission(account, Permission::Accounts)?;
    Ok(account.username)
}

fn bad(message: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message)
}

fn write_error(issue: anyhow::Error) -> ApiError {
    let message = issue.to_string();
    let safe = match message.as_str() {
        "代理不存在" => return ApiError(StatusCode::NOT_FOUND, "代理不存在，请刷新列表"),
        "备用代理不存在" => "备用代理不存在，请重新选择",
        "代理编号重复" => "代理编号重复",
        "备用代理不能形成循环" => "备用代理不能形成循环，请更换备用代理",
        "该代理仍被设为备用代理" => "请先调整引用此代理的备用配置",
        "代理配置已修改，请重试" => "代理配置已修改，请刷新后重试",
        "代理名称须为 1 至 120 个字符" => "代理名称须为 1 至 120 个字符",
        "代理主机长度无效" | "代理主机格式无效" => {
            "代理主机格式无效，请填写域名或 IP 地址"
        }
        "代理端口须在 1 至 65535 范围内" => "代理端口须在 1 至 65535 范围内",
        "代理用户名格式无效" => "代理用户名格式无效",
        "代理到期时间无效" => "代理到期时间无效",
        "代理密码格式无效" => "代理密码格式无效",
        "设置密码时须填写代理用户名" => "设置密码时须填写代理用户名",
        "代理数量达到上限" => "代理数量达到上限",
        "代理已禁用或到期" => "代理已禁用或到期",
        _ => {
            tracing::warn!("系统代理处理失败");
            return ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "暂时无法处理代理配置，请稍后重试",
            );
        }
    };
    bad(safe)
}

fn id(value: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(value).map_err(|_| bad("代理编号格式无效"))
}

async fn test(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    Extension(geo): Extension<GeoX>,
    headers: HeaderMap,
    Path(proxy): Path<String>,
) -> Api {
    assess(state, store, geo, headers, proxy, false).await
}

async fn quality(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    Extension(geo): Extension<GeoX>,
    headers: HeaderMap,
    Path(proxy): Path<String>,
) -> Api {
    assess(state, store, geo, headers, proxy, true).await
}

async fn assess(
    state: Arc<State>,
    store: DownloadProxies,
    geo: GeoX,
    headers: HeaderMap,
    proxy: String,
    quality: bool,
) -> Api {
    let actor = authorize(&state, &headers, true).await?;
    let _permit = store.tests().try_acquire().map_err(|_| {
        ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "代理检测正在进行，请稍后重试",
        )
    })?;
    let endpoint = store.endpoint(id(&proxy)?).await.map_err(write_error)?;
    let row = store
        .run_check(endpoint, geo.snapshot(), quality)
        .await
        .map_err(write_error)?;
    let action = if quality {
        "check_download_proxy_quality"
    } else {
        "test_download_proxy"
    };
    audit(&state, &actor, action, &proxy);
    Ok(Json(row.view(now())))
}

fn audit(state: &State, actor: &str, action: &'static str, resource: &str) {
    state.history.operation(actor, resource, action, "success");
}
