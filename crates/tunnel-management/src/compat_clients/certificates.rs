//! 生成并保存兼容客户端入口的自签 TLS 服务端证书
//!
//! 创建时间：2026-12-11T22:34:54+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{CompatClients, Protocol};
use crate::{Api, ApiError, role_permissions::admin_session, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Request, State as AppState},
    http::StatusCode,
    routing::post,
};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc};
use tokio::sync::Semaphore;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::normalize_public_domain;
use zeroize::Zeroizing;

/// 单张证书允许的 SAN 条目数。
const MAX_NAMES: usize = 32;

/// 同时运行的阻塞证书生成任务数。
static GENERATION_SLOTS: Semaphore = Semaphore::const_new(2);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Generate {
    revision: u64,
    subject_alt_names: Vec<String>,
}

/// 注册两个协议的管理员证书生成入口。
pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/settings/compat-clients/frp/tls-certificate",
            post(generate).layer(Extension(Protocol::Frp)),
        )
        .route(
            "/api/v1/settings/compat-clients/neutrino/tls-certificate",
            post(generate).layer(Extension(Protocol::Neutrino)),
        )
        .layer(DefaultBodyLimit::max(64 * 1024))
}

/// 生成并按预期修订保存证书与私钥，返回脱敏配置。
async fn generate(
    AppState(state): AppState<Arc<State>>,
    Extension(store): Extension<CompatClients>,
    Extension(protocol): Extension<Protocol>,
    Extension(native): Extension<Arc<NativeIngress>>,
    request: Request,
) -> Api {
    write_guard(request.headers())?;
    let admin = admin_session(&state, request.headers()).await?;
    let Json(input) = Json::<Generate>::from_request(request, &())
        .await
        .map_err(|error| ApiError(error.status(), "证书生成请求格式无效"))?;
    let names = normalize_names(input.subject_alt_names)?;
    let permit = GENERATION_SLOTS
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "证书生成繁忙，请稍后重试"))?;
    let unavailable = || ApiError(StatusCode::SERVICE_UNAVAILABLE, "证书生成失败，请稍后重试");
    let (certificate, key) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        tunnel_pki::generate_compat_server_certificate(names)
    })
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;

    let view = store
        .replace_tls(
            protocol,
            input.revision,
            Zeroizing::new(certificate),
            key,
            admin.username,
            native,
        )
        .await?;
    Ok(Json(view))
}

/// 校验并去重证书名称，保留输入顺序以选择证书主名称。
fn normalize_names(input: Vec<String>) -> Result<Vec<String>, ApiError> {
    if !(1..=MAX_NAMES).contains(&input.len()) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "证书须填写 1 至 32 个 DNS 名称或 IP 地址",
        ));
    }
    let invalid = || ApiError(StatusCode::BAD_REQUEST, "证书包含无效的 DNS 名称或 IP 地址");
    let mut names = Vec::with_capacity(input.len());
    for entry in &input {
        if entry.len() > 253 {
            return Err(invalid());
        }
        let host = entry.trim();
        let ip = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host);
        let name = match ip.parse::<IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => {
                let name = normalize_public_domain(host).map_err(|_| invalid())?;
                ServerName::try_from(name.strip_prefix("*.").unwrap_or(&name))
                    .map_err(|_| invalid())?;
                name
            }
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}
