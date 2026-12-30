//! 解析管理员的代理设置，含有凭据的写入和批量导入使用加密请求

use super::model::{Input, MAX_IMPORT, MAX_PROXIES, Protocol, Row, now};
use super::{DownloadProxies, audit, authorize, bad, id, write_error};
use crate::credential_input::{CredentialJson, Envelope, decrypt_bounded};
use crate::{Api, ApiError, write_guard};
use axum::{
    Extension, Json,
    extract::{FromRequest, Path, Query, Request, State as AppState},
    http::HeaderMap,
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashSet, sync::Arc};
use tunnel_geox::GeoX;
use tunnel_session::State;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Deserialize)]
pub(super) struct ListQuery {
    page: Option<usize>,
    page_size: Option<usize>,
    keyword: Option<String>,
    protocol: Option<Protocol>,
    status: Option<String>,
    sort: Option<String>,
    order: Option<String>,
}

pub(super) async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Api {
    authorize(&state, &headers, false).await?;
    let page = query.page.unwrap_or(1);
    let size = crate::list_page_size(query.page_size);
    if page == 0 || !(1..=100).contains(&size) {
        return Err(bad("代理分页参数无效"));
    }
    let timestamp = now();
    let keyword = query
        .keyword
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if keyword.len() > 256 {
        return Err(bad("代理搜索内容过长"));
    }
    let document = store.snapshot().await;
    let mut rows: Vec<_> = document
        .rows
        .into_iter()
        .filter(|row| {
            let config = &row.config;
            query
                .protocol
                .is_none_or(|protocol| config.protocol == protocol)
                && query
                    .status
                    .as_deref()
                    .is_none_or(|status| row.status(timestamp) == status)
                && (keyword.is_empty()
                    || [&config.name, &config.host]
                        .iter()
                        .any(|value| value.to_lowercase().contains(&keyword))
                    || config
                        .username
                        .as_deref()
                        .is_some_and(|value| value.to_lowercase().contains(&keyword))
                    || config.port.to_string().contains(&keyword))
        })
        .collect();
    rows.sort_by(|left, right| {
        let ordering = match query.sort.as_deref() {
            Some("name") => left.config.name.cmp(&right.config.name),
            Some("protocol") => left
                .config
                .protocol
                .label()
                .cmp(right.config.protocol.label()),
            Some("status") => left.status(timestamp).cmp(right.status(timestamp)),
            Some("expires_at") => left.config.expires_at.cmp(&right.config.expires_at),
            Some("latency_ms") => left.latency_ms().cmp(&right.latency_ms()),
            _ => left.created_at.cmp(&right.created_at),
        };
        let ordering = ordering.then(left.id.cmp(&right.id));
        if query.order.as_deref() == Some("asc") {
            ordering
        } else {
            ordering.reverse()
        }
    });
    let total = rows.len();
    let page = page.min(total.div_ceil(size).max(1));
    let items = rows
        .into_iter()
        .skip((page - 1) * size)
        .take(size)
        .map(|row| row.view(timestamp))
        .collect::<Vec<_>>();
    Ok(Json(
        json!({ "items": items, "total": total, "page": page, "page_size": size }),
    ))
}

pub(super) async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<Input>,
) -> Api {
    let actor = authorize(&state, &headers, true).await?;
    let row = store
        .change(move |store, document| {
            let row = store.candidate(Uuid::new_v4(), input, None)?;
            document.rows.push(row.clone());
            Ok(row)
        })
        .await
        .map_err(write_error)?;
    audit(&state, &actor, "create_download_proxy", &row.id.to_string());
    Ok(Json(row.view(now())))
}

pub(super) async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    headers: HeaderMap,
    Path(proxy): Path<String>,
    CredentialJson(input): CredentialJson<Input>,
) -> Api {
    let actor = authorize(&state, &headers, true).await?;
    let id = id(&proxy)?;
    let row = store
        .change(move |store, document| {
            let row = document
                .rows
                .iter_mut()
                .find(|row| row.id == id)
                .ok_or_else(|| anyhow::anyhow!("代理不存在"))?;
            *row = store.candidate(id, input, Some(row))?;
            Ok(row.clone())
        })
        .await
        .map_err(write_error)?;
    audit(&state, &actor, "update_download_proxy", &proxy);
    Ok(Json(row.view(now())))
}

pub(super) async fn remove(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    Extension(geo): Extension<GeoX>,
    headers: HeaderMap,
    Path(proxy): Path<String>,
) -> Api {
    let actor = authorize(&state, &headers, true).await?;
    let id = id(&proxy)?;
    let references = store.reference_lock().lock_owned().await;
    if geo
        .view()
        .settings
        .proxy_id
        .as_deref()
        .and_then(|value| Uuid::parse_str(value).ok())
        == Some(id)
    {
        return Err(bad("此代理正在用于 GeoX 下载，请先在 GeoX 数据页更换代理"));
    }
    let _references = store
        .change(move |_, document| {
            anyhow::ensure!(
                document
                    .rows
                    .iter()
                    .all(|row| row.config.fallback_id != Some(id)),
                "该代理仍被设为备用代理"
            );
            let index = document
                .rows
                .iter()
                .position(|row| row.id == id)
                .ok_or_else(|| anyhow::anyhow!("代理不存在"))?;
            document.rows.remove(index);
            Ok(references)
        })
        .await
        .map_err(write_error)?;
    audit(&state, &actor, "delete_download_proxy", &proxy);
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Import {
    #[serde(default)]
    items: Vec<Input>,
    #[serde(default)]
    urls: Vec<Zeroizing<String>>,
}

const MAX_IMPORT_CLEAR_BYTES: usize = 256 * 1024;
/// HTTP 加密封装的字节上限，解密后的明文单独限额
pub(super) const MAX_IMPORT_WIRE_BYTES: usize = 384 * 1024;

pub(super) struct ImportEnvelope(Import);

impl<S: Send + Sync> FromRequest<S> for ImportEnvelope {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (parts, body) = request.into_parts();
        write_guard(&parts.headers)?;
        let Json(envelope) =
            Json::<Envelope>::from_request(Request::from_parts(parts.clone(), body), state)
                .await
                .map_err(|_| bad("导入内容须使用有效的加密请求，文件大小不可超过 256 KiB"))?;
        Ok(Self(decrypt_bounded(
            &parts,
            envelope,
            MAX_IMPORT_CLEAR_BYTES,
        )?))
    }
}

pub(super) async fn import(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    headers: HeaderMap,
    ImportEnvelope(input): ImportEnvelope,
) -> Api {
    let actor = authorize(&state, &headers, true).await?;
    let mut items = input.items;
    if items.is_empty() && input.urls.is_empty() {
        return Err(bad("请输入要导入的代理"));
    }
    if input.urls.len() > MAX_IMPORT {
        return Err(bad("每次最多输入 20 条代理链接"));
    }
    if items.len() + input.urls.len() > MAX_PROXIES {
        return Err(bad("每次最多导入 256 个代理"));
    }
    for url in input.urls {
        items.push(Input::from_url(&url).map_err(|_| bad("导入内容中有无效的代理链接"))?);
    }
    let count = items.len();
    store
        .change(move |store, document| {
            let mut seen = HashSet::new();
            for input in items {
                let id = input.id.unwrap_or_else(Uuid::new_v4);
                anyhow::ensure!(seen.insert(id), "代理编号重复");
                let index = document.rows.iter().position(|row| row.id == id);
                let row = store.candidate(id, input, index.map(|index| &document.rows[index]))?;
                if let Some(index) = index {
                    document.rows[index] = row;
                } else {
                    document.rows.push(row);
                }
            }
            Ok(())
        })
        .await
        .map_err(write_error)?;
    audit(&state, &actor, "import_download_proxies", "system");
    Ok(Json(json!({ "count": count })))
}

pub(super) async fn export(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<DownloadProxies>,
    headers: HeaderMap,
) -> Api {
    authorize(&state, &headers, false).await?;
    let items = store
        .snapshot()
        .await
        .rows
        .iter()
        .map(Row::export)
        .collect::<Vec<_>>();
    Ok(Json(json!({ "items": items })))
}
