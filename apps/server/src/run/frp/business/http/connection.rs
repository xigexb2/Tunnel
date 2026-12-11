//! 在 HTTP 业务监听上接收 HTTP/1.1 和明文 HTTP/2 连接

use super::{
    BoxStream, Business, HEADER_TIMEOUT, MAX_BUFFER, MAX_HEADERS, UpgradeSlot, handle, response,
};
use anyhow::{Context, Result};
use hyper::{Method, Request, StatusCode, Version, body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// 在指定的 HTTP 入口选择协议，并限制等候首个请求的时间
pub(in super::super) async fn serve(
    socket: BoxStream,
    peer: SocketAddr,
    business: Arc<Business>,
) -> Result<()> {
    let pending = Arc::new(UpgradeSlot::default());
    let first_request = CancellationToken::new();
    let request_seen = first_request.clone();
    let upgrade = pending.clone();

    let mut http = Builder::new(TokioExecutor::new());
    http.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUFFER);
    http.http2()
        .max_concurrent_streams(32)
        .max_header_list_size(MAX_BUFFER as u32)
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(15));

    let service = service_fn(move |request: Request<Incoming>| {
        request_seen.cancel();
        let business = business.clone();
        let upgrade = upgrade.clone();
        async move {
            let response =
                if request.version() == Version::HTTP_2 && request.method() == Method::CONNECT {
                    response(StatusCode::METHOD_NOT_ALLOWED)
                } else {
                    handle(request, &business, peer, &upgrade).await
                };
            Ok::<_, Infallible>(response)
        }
    });
    let connection = http.serve_connection_with_upgrades(TokioIo::new(socket), service);
    let mut connection = std::pin::pin!(connection);
    tokio::select! {
        result = &mut connection => result.map_err(anyhow::Error::from_boxed)?,
        result = timeout(HEADER_TIMEOUT, first_request.cancelled()) => {
            result.context("等待 FRP HTTP 首个请求超时")?;
            connection.await.map_err(anyhow::Error::from_boxed)?;
        }
    }
    let upgrade = pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(upgrade) = upgrade {
        upgrade.relay().await?;
    }
    Ok(())
}
