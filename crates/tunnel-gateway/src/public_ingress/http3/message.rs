//! 检查 HTTP/3 消息边界，并按流控发送响应帧。

use super::{IO_TIMEOUT, ResponseStream};
use anyhow::Result;
use http_body_util::BodyExt;
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes},
    header::{self, HeaderMap, HeaderName},
};
use std::time::Duration;
use tokio::time::timeout;

const MAX_HEADERS: usize = 96;

pub(super) fn request_length(
    request: &Request<()>,
) -> std::result::Result<Option<u64>, StatusCode> {
    let headers = request.headers();
    if headers.len() > MAX_HEADERS
        || connection_headers(headers)
        || headers.get_all(header::TE).iter().any(|value| {
            !value
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"trailers")
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.method() == Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if headers.contains_key(header::EXPECT) {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some()
        || length.as_bytes().is_empty()
        || !length.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    length
        .to_str()
        .ok()
        .and_then(|length| length.parse().ok())
        .map(Some)
        .ok_or(StatusCode::BAD_REQUEST)
}

fn connection_headers(headers: &HeaderMap) -> bool {
    [
        header::CONNECTION,
        header::UPGRADE,
        header::TRANSFER_ENCODING,
        HeaderName::from_static("keep-alive"),
    ]
    .iter()
    .any(|name| headers.contains_key(name))
        || headers.contains_key("proxy-connection")
}

pub(super) async fn send_response<B>(
    stream: &mut ResponseStream,
    response: Response<B>,
    response_idle_timeout: Duration,
) -> Result<()>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (mut parts, mut body) = response.into_parts();
    for name in [
        header::CONNECTION,
        header::UPGRADE,
        header::TRANSFER_ENCODING,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ] {
        parts.headers.remove(name);
    }
    timeout(
        IO_TIMEOUT,
        stream.send_response(Response::from_parts(parts, ())),
    )
    .await??;
    while let Some(frame) = timeout(response_idle_timeout, body.frame()).await? {
        match frame
            .map_err(|error| anyhow::Error::from_boxed(error.into()))?
            .into_data()
        {
            Ok(data) => {
                timeout(IO_TIMEOUT, stream.send_data(data)).await??;
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    timeout(IO_TIMEOUT, stream.send_trailers(trailers)).await??;
                }
            }
        }
    }
    Ok(())
}
