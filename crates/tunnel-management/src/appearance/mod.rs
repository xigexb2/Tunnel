//! 全站外观公开读取，写入仅允许个人空间的管理员。

mod images;
mod persistence;
mod svg;

use self::images::{Image, MAX_BASE64_BYTES};
use crate::{Api, ApiError, accounts, projects, write_guard};
use anyhow::{Context, Result};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Path, Request, State as AppState},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::{Mutex, RwLock};
use tunnel_authorization::Permission;
use tunnel_session::State;

const DEFAULT_NAME: &str = "Xigexb Tunnel";
const SETTINGS_PATH: &str = "/api/v1/appearance";
const MAX_BODY_BYTES: usize = 3 * MAX_BASE64_BYTES + 4096;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    revision: u64,
    site_name: String,
    logo: Option<Image>,
    logo_dark: Option<Image>,
    favicon: Option<Image>,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            revision: 0,
            site_name: DEFAULT_NAME.to_owned(),
            logo: None,
            logo_dark: None,
            favicon: None,
        }
    }
}

impl Document {
    fn describe(&self) -> Value {
        let asset_url = |name, asset: &Option<Image>| {
            asset
                .as_ref()
                .map(|_| format!("{SETTINGS_PATH}/assets/{name}?v={}", self.revision))
        };
        json!({
            "site_name": self.site_name,
            "version": env!("CARGO_PKG_VERSION"),
            "revision": self.revision.to_string(),
            "logo": asset_url("logo", &self.logo),
            "logo_dark": asset_url("logo-dark", &self.logo_dark),
            "favicon": asset_url("favicon", &self.favicon),
        })
    }

    fn validate(&self) -> Result<(), ApiError> {
        valid_name(&self.site_name)?;
        for image in [&self.logo, &self.logo_dark].into_iter().flatten() {
            image.validate(false)?;
        }
        if let Some(favicon) = &self.favicon {
            favicon.validate(true)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Appearance(Arc<Inner>);

struct Inner {
    path: PathBuf,
    document: RwLock<Document>,
    writing: Mutex<()>,
}

impl Appearance {
    pub async fn open(data: &std::path::Path) -> Result<Self> {
        let path = data.join("console-appearance.json");
        let read = path.clone();
        let document = tokio::task::spawn_blocking(move || {
            let document = persistence::load(&read)?;
            document
                .validate()
                .map_err(|error| anyhow::anyhow!(error.1))?;
            Ok::<_, anyhow::Error>(document)
        })
        .await
        .context("读取管理台外观设置任务失败")??;
        Ok(Self(Arc::new(Inner {
            path,
            document: RwLock::new(document),
            writing: Mutex::new(()),
        })))
    }

    async fn commit(self, change: Change) -> Result<Value, ApiError> {
        let _writing = self
            .0
            .writing
            .try_lock()
            .map_err(|_| ApiError(StatusCode::CONFLICT, "外观设置正在保存，请稍后重试"))?;
        let mut next = self.0.document.read().await.clone();
        if next.revision != change.revision {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "外观设置已更新，请刷新后重试",
            ));
        }
        let path = self.0.path.clone();
        let next = tokio::task::spawn_blocking(move || {
            change.apply(&mut next)?;
            persistence::save(&path, &next).map_err(unavailable)?;
            Ok::<_, ApiError>(next)
        })
        .await
        .map_err(unavailable)??;
        let result = next.describe();
        *self.0.document.write().await = next;
        Ok(result)
    }
}

fn unavailable(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "管理台外观设置写入失败");
    ApiError(StatusCode::SERVICE_UNAVAILABLE, "暂时无法保存外观设置")
}

#[derive(Default)]
enum ImageChange {
    #[default]
    Keep,
    Replace(Option<Image>),
}

impl<'de> Deserialize<'de> for ImageChange {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Option::deserialize(input).map(Self::Replace)
    }
}

impl ImageChange {
    fn apply(self, image: &mut Option<Image>, favicon: bool) -> Result<(), ApiError> {
        if let Self::Replace(new) = self {
            if let Some(asset) = &new {
                asset.validate(favicon)?;
            }
            *image = new;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    #[serde(deserialize_with = "read_revision")]
    revision: u64,
    site_name: String,
    #[serde(default)]
    logo: ImageChange,
    #[serde(default)]
    logo_dark: ImageChange,
    #[serde(default)]
    favicon: ImageChange,
}

fn read_revision<'de, D: serde::Deserializer<'de>>(input: D) -> Result<u64, D::Error> {
    String::deserialize(input)?
        .parse()
        .map_err(serde::de::Error::custom)
}

fn valid_name(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 48 || name.chars().any(char::is_control) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "网站名称须为 1 至 48 个可显示字符",
        ));
    }
    Ok(name)
}

impl Change {
    fn apply(self, document: &mut Document) -> Result<(), ApiError> {
        document.site_name = valid_name(&self.site_name)?.to_owned();
        self.logo.apply(&mut document.logo, false)?;
        self.logo_dark.apply(&mut document.logo_dark, false)?;
        self.favicon.apply(&mut document.favicon, true)?;
        document.revision = document
            .revision
            .checked_add(1)
            .ok_or(ApiError(StatusCode::CONFLICT, "外观设置版本已达到上限"))?;
        Ok(())
    }
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(SETTINGS_PATH, get(settings).put(update))
        .route("/api/v1/appearance/assets/{asset}", get(asset))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

async fn settings(Extension(appearance): Extension<Appearance>) -> Json<Value> {
    Json(appearance.0.document.read().await.describe())
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(appearance): Extension<Appearance>,
    request: Request,
) -> Api {
    let headers = request.headers();
    write_guard(headers)?;
    if headers.contains_key(header::AUTHORIZATION) || projects::requested(headers)?.is_some() {
        return Err(ApiError(StatusCode::FORBIDDEN, "请在个人空间管理外观"));
    }
    let account = accounts::session_account(&state, headers).await?;
    let account = accounts::check_permission(account, Permission::Accounts)?;
    let Json(change) = Json::<Change>::from_request(request, &state)
        .await
        .map_err(|error| ApiError(error.status(), "外观设置格式或大小无效"))?;
    // 保存一旦开始，请求断开后仍须完成磁盘替换和内存更新。
    tokio::spawn(async move {
        let result = appearance.commit(change).await?;
        state.history.operation(
            &account.username,
            "appearance",
            "update",
            "console_appearance",
        );
        Ok(Json(result))
    })
    .await
    .map_err(unavailable)?
}

async fn asset(
    Extension(appearance): Extension<Appearance>,
    Path(asset): Path<String>,
) -> Result<Response, ApiError> {
    let document = appearance.0.document.read().await;
    let image = match asset.as_str() {
        "logo" => document.logo.as_ref(),
        "logo-dark" => document.logo_dark.as_ref(),
        "favicon" => document.favicon.as_ref(),
        _ => None,
    }
    .ok_or(ApiError(StatusCode::NOT_FOUND, "外观图片不存在"))?;
    let mut response = image.body().into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(image.mime()));
    // 浏览器直接导航至图片时也不能把 SVG 当作具备站点权限的文档。
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox; default-src 'none'; style-src 'unsafe-inline'"),
    );
    Ok(response)
}
