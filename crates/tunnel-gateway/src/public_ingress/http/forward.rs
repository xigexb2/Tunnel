//! 转发普通 HTTP 请求和后端 WebSocket 握手。

use super::{
    MAX_BUFFER, MAX_HEADERS, ProxyError, ProxyResponse, RouteAccess,
    body::{AbortDriver, BODY_IDLE_LIMIT, ProxyStream},
    empty, error_response, headers,
    websocket::Switched,
};
use crate::{public_ingress::work::PublicStream, relay::Activity};
use anyhow::{Context, Result, ensure};
use http_body_util::BodyExt;
use hyper::{
    HeaderMap, Request, StatusCode,
    body::{Body, Bytes},
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::TokioIo;
use std::sync::{Arc, Mutex};

pub(super) async fn forward<B>(
    mut work: PublicStream,
    mut request: Request<B>,
    config: &tunnel_storage::PublicRouteConfig,
    response_headers: HeaderMap,
    frontend_upgrade: Option<(OnUpgrade, String)>,
    switched: Option<&Mutex<Option<Switched>>>,
) -> Result<ProxyResponse>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    let hook_headers = work.take_hook_headers();
    config
        .registered_hook_headers
        .apply_request(request.headers_mut())?;
    hook_headers.apply_request(request.headers_mut())?;
    let mut revoked = work.revocation();
    let work_task = work.take_work_task();
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_BUFFER)
        .max_headers(MAX_HEADERS)
        .handshake(TokioIo::new(work))
        .await?;
    let driver = AbortDriver(
        tokio::spawn(async move {
            if let Err(error) = connection.with_upgrades().await {
                tracing::debug!(%error, "HTTP 目标连接已结束");
            }
        }),
        work_task,
    );
    // 活跃上传可持续转发，只有等待响应首部期间长时间无业务数据才释放中继。
    let activity = Arc::new(Activity::new());
    let request = request.map(|body| ProxyStream::new(body).with_upload(activity.clone()));
    let mut response = tokio::select! {
        biased;
        _ = revoked.changed() => anyhow::bail!("HTTP 路由授权已撤销"),
        response = sender.send_request(request) => response?,
        _ = activity.idle_at_least(BODY_IDLE_LIMIT) => {
            return Ok(error_response(StatusCode::GATEWAY_TIMEOUT));
        }
    };
    let is_upgrade = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    if is_upgrade {
        let (frontend, expected) = frontend_upgrade.context("请求未授权连接升级")?;
        ensure!(
            headers::is_websocket(response.headers())?,
            "目标返回未协商的升级协议"
        );
        let mut accept = response.headers().get_all("sec-websocket-accept").iter();
        ensure!(
            accept.next().is_some_and(|value| value == &expected) && accept.next().is_none(),
            "目标未确认 WebSocket 握手"
        );
        headers::prepare_response(response.headers_mut(), true, response_headers)?;
        config
            .registered_hook_headers
            .apply_response(response.headers_mut())?;
        hook_headers.apply_response(response.headers_mut())?;
        let backend = upgrade::on(&mut response);
        *switched
            .context("当前协议未启用 WebSocket 升级")?
            .lock()
            .map_err(|_| anyhow::anyhow!("HTTP 升级状态无法使用"))? = Some(Switched::Proxied {
            frontend,
            backend,
            _driver: driver,
            revoked,
        });
        return Ok(response.map(|_| empty()));
    }
    headers::prepare_response(response.headers_mut(), false, response_headers)?;
    config
        .registered_hook_headers
        .apply_response(response.headers_mut())?;
    hook_headers.apply_response(response.headers_mut())?;
    // 只要响应仍在转发就保留驱动，客户端提前断开时取消对应目标连接
    let access = RouteAccess(revoked);
    let body_access = access.clone();
    let mut response = response.map(|body| {
        ProxyStream::new(body)
            .with_response(driver, body_access)
            .boxed_unsync()
    });
    response.extensions_mut().insert(access);
    Ok(response)
}
