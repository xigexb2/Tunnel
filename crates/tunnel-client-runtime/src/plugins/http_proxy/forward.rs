//! 在代理与固定上游之间重新编码 HTTP/1.1，并逐帧转发消息体

use super::{
    super::reverse_http::{Driver, StreamBody, headers},
    DIAL_TIMEOUT,
};
use axum::body::Body;
use hyper::{
    Request, Response, StatusCode, Version,
    body::Incoming,
    client::conn::http1,
    header::{self, HeaderValue},
};
use hyper_util::rt::TokioIo;
use std::{net::SocketAddr, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tunnel_transport::tune_tcp;

const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) async fn exchange(
    mut request: Request<Incoming>,
    destination: SocketAddr,
) -> Result<Response<Body>, StatusCode> {
    let request_headers = request.headers_mut();
    if request_headers.contains_key(header::UPGRADE) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request_headers.contains_key(header::EXPECT) {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    headers::strip_hop(request_headers).map_err(|_| StatusCode::BAD_REQUEST)?;
    request_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    request_headers.append(header::VIA, via(Version::HTTP_11));

    // 拨号地址只来自已匹配的白名单，响应重定向原样返回客户端
    let stream = timeout(DIAL_TIMEOUT, TcpStream::connect(destination))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    tune_tcp(&stream);
    let (mut sender, connection) = http1::Builder::new()
        .max_headers(64)
        .max_buf_size(16 * 1024)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = request.map(|body| StreamBody {
        body,
        _driver: None,
    });
    let mut upstream = timeout(RESPONSE_HEAD_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if upstream.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let received_version = upstream.version();
    headers::strip_hop(upstream.headers_mut()).map_err(|_| StatusCode::BAD_GATEWAY)?;
    upstream
        .headers_mut()
        .append(header::VIA, via(received_version));
    *upstream.version_mut() = Version::HTTP_11;
    Ok(upstream.map(|body| {
        Body::new(StreamBody {
            body,
            _driver: Some(driver),
        })
    }))
}

fn via(version: Version) -> HeaderValue {
    HeaderValue::from_static(if version == Version::HTTP_10 {
        "1.0 xigexb-tunnel"
    } else {
        "1.1 xigexb-tunnel"
    })
}
