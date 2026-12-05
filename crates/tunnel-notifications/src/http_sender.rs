//! 机器人与通用 Webhook 的发送与结果分类

mod payload;
mod settings;
pub(super) use settings::Settings;

use crate::{Notice, SendResult, destination::Destination};
use http::{
    HeaderValue, Request, StatusCode,
    header::{CONTENT_TYPE, HOST, RETRY_AFTER},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};

const MAX_RESPONSE: usize = 32 * 1024;

/// 生成平台请求并使用出站策略直连，连接和响应处理受调用方投递时限约束
pub(super) async fn send(
    destination: &Destination,
    kind: &str,
    settings: &Settings,
    notice: &Notice<'_>,
    phase: &str,
) -> SendResult {
    let (Ok(mut url), Ok(mut headers)) = (settings.url(kind), settings.header_map()) else {
        return SendResult::Failed("invalid_config");
    };
    let now = tunnel_pki::now();
    let body = match payload::render(kind, settings, notice, phase, &mut url, now) {
        Ok(body) => body,
        Err(result) => return result,
    };
    if kind == "webhook"
        && let Err(result) = payload::sign_webhook(&mut headers, settings, notice.id, now, &body)
    {
        return result;
    }
    let Some(host) = url.host_str() else {
        return SendResult::Failed("invalid_config");
    };
    let host = host.trim_matches(['[', ']']);
    let clear_http = url.scheme() == "http";
    let port = url.port_or_known_default().unwrap_or(443);
    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let Ok(authority) = HeaderValue::from_str(authority) else {
        return SendResult::Failed("invalid_config");
    };
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(HOST, authority);
    let mut request = Request::post(url[url::Position::BeforePath..].to_owned());
    if let Some(map) = request.headers_mut() {
        *map = headers;
    }
    let Ok(request) = request.body(Full::new(Bytes::from(body))) else {
        return SendResult::Failed("invalid_config");
    };
    let tcp = match destination.tcp(host, port, clear_http).await {
        Ok(tcp) => tcp,
        Err(error) => return error.delivery(),
    };
    if clear_http {
        exchange(tcp, request, kind, settings).await
    } else {
        match destination.secure(host, tcp).await {
            Ok(tls) => exchange(tls, request, kind, settings).await,
            Err(error) => error.delivery(),
        }
    }
}

// HTTP 状态与渠道业务确认分别判断，并限制响应头缓冲区和回包正文
async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<Full<Bytes>>,
    kind: &str,
    settings: &Settings,
) -> SendResult {
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(MAX_RESPONSE);
    let Ok((mut sender, connection)) = builder.handshake(TokioIo::new(stream)).await else {
        return SendResult::Retry("http_connect_failed", None);
    };
    let _connection = AbortOnDrop(tokio::spawn(connection).abort_handle());
    // HTTP 回包丢失时可以重试，Webhook 接收方可按固定投递标识去重
    let Ok(response) = sender.send_request(request).await else {
        return SendResult::Retry("http_response_missing", None);
    };
    let status = response.status();
    if status.is_server_error()
        || matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
        )
    {
        return SendResult::Retry(
            "http_retryable_status",
            response.headers().get(RETRY_AFTER).and_then(retry_after),
        );
    }
    if !status.is_success() {
        return SendResult::Failed("http_rejected");
    }
    if kind == "webhook" && settings.response_code_field.is_none() {
        return SendResult::Success;
    }
    let body = match Limited::new(response.into_body(), MAX_RESPONSE)
        .collect()
        .await
    {
        Ok(body) => body.to_bytes(),
        Err(error) if error.is::<http_body_util::LengthLimitError>() => {
            return SendResult::Failed("platform_response_too_large");
        }
        Err(_) => return SendResult::Retry("http_response_unreadable", None),
    };
    let Ok(result) = serde_json::from_slice::<Value>(&body) else {
        return SendResult::Failed("invalid_platform_response");
    };
    let (key, expected) = match kind {
        "webhook" => (
            settings.response_code_field.as_deref().unwrap_or_default(),
            settings.response_code_value.unwrap_or(0),
        ),
        "feishu" if result.get("code").is_some() => ("code", 0),
        "feishu" => ("StatusCode", 0),
        _ => ("errcode", 0),
    };
    match result.get(key).and_then(Value::as_i64) {
        Some(code) if code == expected => SendResult::Success,
        Some(45009) if kind == "wecom" => SendResult::Retry("platform_throttled", None),
        Some(_) => SendResult::Failed("platform_business_rejected"),
        None => SendResult::Failed("invalid_platform_response"),
    }
}

fn retry_after(value: &HeaderValue) -> Option<Duration> {
    let value = value.to_str().ok()?;
    value.parse().ok().map(Duration::from_secs).or_else(|| {
        httpdate::parse_http_date(value)
            .ok()?
            .duration_since(SystemTime::now())
            .ok()
    })
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
