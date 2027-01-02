//! HTTP/1.1 响应适配到 HTTP/3。

use anyhow::{Result, ensure};
use bytes::Bytes;
use hyper::{
    Response,
    header::{HeaderName, HeaderValue},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    time::timeout,
};

pub(super) async fn read(client: &mut DuplexStream) -> Result<Vec<u8>> {
    let mut response = Vec::with_capacity(16 * 1024);
    let mut chunk = [0_u8; 16 * 1024];
    let head_end = loop {
        let read = timeout(Duration::from_secs(15), client.read(&mut chunk)).await??;
        ensure!(read != 0, "Server HTTP 响应为空");
        response.extend_from_slice(&chunk[..read]);
        ensure!(response.len() <= 64 * 1024, "Server HTTP 响应头过大");
        if let Some(end) = response.windows(4).position(|value| value == b"\r\n\r\n") {
            break end + 4;
        }
    };
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut parsed = httparse::Response::new(&mut fields);
    let parsed_end = match parsed.parse(&response[..head_end])? {
        httparse::Status::Complete(end) => end,
        httparse::Status::Partial => anyhow::bail!("Server HTTP 响应头不完整"),
    };
    let content_length = parsed.headers.iter().find_map(|field| {
        field
            .name
            .eq_ignore_ascii_case("content-length")
            .then(|| std::str::from_utf8(field.value).ok()?.parse::<usize>().ok())
            .flatten()
    });
    if let Some(length) = content_length {
        let total = parsed_end.saturating_add(length);
        ensure!(total <= 16 * 1024 * 1024, "Server HTTP 响应体过大");
        while response.len() < total {
            let read = timeout(Duration::from_secs(15), client.read(&mut chunk)).await??;
            ensure!(read != 0, "Server HTTP 响应体提前结束");
            response.extend_from_slice(&chunk[..read]);
        }
        response.truncate(total);
    } else {
        timeout(Duration::from_secs(15), client.read_to_end(&mut response)).await??;
    }
    Ok(response)
}

pub(super) async fn write(
    stream: &mut h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    raw: &[u8],
) -> Result<()> {
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut fields);
    let head = match response.parse(raw)? {
        httparse::Status::Complete(end) => end,
        httparse::Status::Partial => anyhow::bail!("Server HTTP 响应头不完整"),
    };
    let status = response.code.unwrap_or(502);
    let mut builder = Response::builder().status(status);
    let mut length = None;
    for field in response.headers.iter() {
        if matches!(
            field.name.to_ascii_lowercase().as_str(),
            "connection" | "transfer-encoding" | "keep-alive"
        ) {
            continue;
        }
        if field.name.eq_ignore_ascii_case("content-length") {
            length = std::str::from_utf8(field.value)
                .ok()
                .and_then(|value| value.parse::<usize>().ok());
        }
        builder = builder.header(
            HeaderName::from_bytes(field.name.as_bytes())?,
            HeaderValue::from_bytes(field.value)?,
        );
    }
    let body_end = length.map_or(raw.len(), |size| head.saturating_add(size).min(raw.len()));
    stream.send_response(builder.body(())?).await?;
    if body_end > head {
        stream
            .send_data(Bytes::copy_from_slice(&raw[head..body_end]))
            .await?;
    }
    stream.finish().await?;
    Ok(())
}
