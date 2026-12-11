//! 为复用的 FRP HTTP 入口接收明文 HTTP/2 请求
//!
//! 创建时间：2026-12-11T22:12:28+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{BoxStream, Business, MAX_BUFFER, UpgradeSlot, handle, response};
use anyhow::Result;
use hyper::{Method, Request, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

/// 一条明文 HTTP/2 连接允许并行处理的请求数
const MAX_STREAMS: u32 = 32;

/// 处理已识别为明文 HTTP/2 的连接，每个请求独立选路并转发至 FRP 工作流
pub(in super::super) async fn serve(
    socket: BoxStream,
    peer: SocketAddr,
    business: Arc<Business>,
) -> Result<()> {
    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(MAX_BUFFER as u32)
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(15))
        .serve_connection(
            TokioIo::new(socket),
            service_fn(move |request: Request<Incoming>| {
                let business = business.clone();
                async move {
                    let response = if request.method() == Method::CONNECT {
                        response(StatusCode::METHOD_NOT_ALLOWED)
                    } else {
                        handle(request, &business, peer, &UpgradeSlot::default()).await
                    };
                    Ok::<_, Infallible>(response)
                }
            }),
        )
        .await?;
    Ok(())
}
