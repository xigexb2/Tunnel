//! 驱动同一任务中的 HTTP 请求与回环连接，限制扩展响应占用。

use super::{
    HookFailure,
    changes::{HookChanges, HookHeaders, Rewrite},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, StatusCode,
    body::Bytes,
    header::{ACCEPT, CONNECTION, CONTENT_TYPE, HOST},
};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::net::SocketAddr;
use tokio::net::TcpStream;

// 每个方向允许八个受限头，响应正文预算应覆盖完整集合及其 JSON 转义。
const MAX_RESPONSE_BYTES: usize = 32 * 1024;
const MAX_HEADER_BYTES: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HookDecision {
    decision: Decision,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    headers: HookHeaders,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Deny,
}

pub(super) async fn exchange(
    endpoint: SocketAddr,
    path: &'static str,
    payload: Bytes,
    rewrite: Rewrite,
) -> Result<HookChanges, HookFailure> {
    let stream = TcpStream::connect(endpoint)
        .await
        .map_err(|_| HookFailure::Unavailable)?;
    let request = Request::post(path)
        .header(HOST, endpoint.to_string())
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .header(CONNECTION, "close")
        .body(Full::new(payload))
        .map_err(|_| HookFailure::Unavailable)?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| HookFailure::Unavailable)?;
    let response = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| HookFailure::InvalidResponse)?;
        if response.status() != StatusCode::OK {
            return Err(HookFailure::InvalidResponse);
        }
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| HookFailure::InvalidResponse)?
            .to_bytes();
        let result: HookDecision =
            serde_json::from_slice(&body).map_err(|_| HookFailure::InvalidResponse)?;
        match result.decision {
            Decision::Allow => HookChanges {
                label: result.label,
                headers: result.headers,
            }
            .validate(rewrite),
            Decision::Deny => Err(HookFailure::Denied),
        }
    };
    tokio::pin!(response);
    // 超时或会话取消时，中止请求的同时关闭对应 TCP 套接字。
    tokio::select! {
        result = &mut response => result,
        result = connection => {
            result.map_err(|_| HookFailure::InvalidResponse)?;
            response.await
        }
    }
}
