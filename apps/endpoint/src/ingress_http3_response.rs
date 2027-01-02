//! HTTP/1.1 响应适配到 HTTP/3。

use anyhow::{Context, Result, ensure};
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

const RESPONSE_LIMIT: usize = 16 * 1024 * 1024;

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
    let mut content_length = None;
    for field in parsed
        .headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-length"))
    {
        let value = std::str::from_utf8(field.value).context("Server Content-Length 不是 UTF-8")?;
        let value = value
            .trim()
            .parse::<usize>()
            .context("Server Content-Length 无效")?;
        ensure!(
            content_length.is_none_or(|previous| previous == value),
            "Server 响应包含冲突的 Content-Length"
        );
        content_length = Some(value);
    }
    let chunked = parsed.headers.iter().any(|field| {
        field.name.eq_ignore_ascii_case("transfer-encoding")
            && std::str::from_utf8(field.value).ok().is_some_and(|value| {
                value
                    .split(',')
                    .any(|item| item.trim().eq_ignore_ascii_case("chunked"))
            })
    });
    ensure!(
        !(chunked && content_length.is_some()),
        "Server 响应同时包含 Transfer-Encoding 和 Content-Length"
    );
    if chunked {
        loop {
            if let Some(end) = chunked_end(&response[parsed_end..])? {
                response.truncate(parsed_end + end);
                break;
            }
            let read = timeout(Duration::from_secs(15), client.read(&mut chunk)).await??;
            ensure!(read != 0, "Server 分块响应提前结束");
            response.extend_from_slice(&chunk[..read]);
            ensure!(response.len() <= RESPONSE_LIMIT, "Server HTTP 响应体过大");
        }
    } else if let Some(length) = content_length {
        let total = parsed_end.saturating_add(length);
        ensure!(total <= RESPONSE_LIMIT, "Server HTTP 响应体过大");
        while response.len() < total {
            let read = timeout(Duration::from_secs(15), client.read(&mut chunk)).await??;
            ensure!(read != 0, "Server HTTP 响应体提前结束");
            response.extend_from_slice(&chunk[..read]);
        }
        response.truncate(total);
    } else {
        let remaining = RESPONSE_LIMIT
            .checked_sub(response.len())
            .context("Server HTTP 响应头超过响应体预算")?;
        let mut limited = client.take((remaining + 1) as u64);
        timeout(Duration::from_secs(15), limited.read_to_end(&mut response)).await??;
        ensure!(response.len() <= RESPONSE_LIMIT, "Server HTTP 响应体过大");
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
    let mut chunked = false;
    for field in response.headers.iter() {
        if field.name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = std::str::from_utf8(field.value).ok().is_some_and(|value| {
                value
                    .split(',')
                    .any(|item| item.trim().eq_ignore_ascii_case("chunked"))
            });
            continue;
        }
        if matches!(
            field.name.to_ascii_lowercase().as_str(),
            "connection" | "keep-alive"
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
    let body = if chunked {
        decode_chunked(&raw[head..])?
    } else {
        let body_end = length.map_or(raw.len(), |size| head.saturating_add(size).min(raw.len()));
        raw[head..body_end].to_vec()
    };
    stream.send_response(builder.body(())?).await?;
    if !body.is_empty() {
        stream.send_data(Bytes::from(body)).await?;
    }
    stream.finish().await?;
    Ok(())
}

fn chunked_end(body: &[u8]) -> Result<Option<usize>> {
    let mut offset = 0;
    loop {
        let Some(line_end) = body[offset..].windows(2).position(|pair| pair == b"\r\n") else {
            return Ok(None);
        };
        let line_end = offset + line_end;
        let size = std::str::from_utf8(&body[offset..line_end])?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = usize::from_str_radix(size, 16).context("分块响应长度无效")?;
        offset = line_end + 2;
        if size == 0 {
            loop {
                if offset + 2 > body.len() {
                    return Ok(None);
                }
                if &body[offset..offset + 2] == b"\r\n" {
                    return Ok(Some(offset + 2));
                }
                let Some(trailer_end) = body[offset..].windows(2).position(|pair| pair == b"\r\n")
                else {
                    return Ok(None);
                };
                offset += trailer_end + 2;
            }
        }
        let end = offset.saturating_add(size).saturating_add(2);
        if end > body.len() {
            return Ok(None);
        }
        ensure!(&body[offset + size..end] == b"\r\n", "分块响应缺少结束符");
        offset = end;
    }
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let end = chunked_end(body)?.context("分块响应不完整")?;
    let mut decoded = Vec::new();
    let mut offset = 0;
    while offset < end {
        let line_end = body[offset..]
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .context("分块响应长度缺失")?
            + offset;
        let size = std::str::from_utf8(&body[offset..line_end])?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = usize::from_str_radix(size, 16).context("分块响应长度无效")?;
        offset = line_end + 2;
        ensure!(
            decoded.len().saturating_add(size) <= 16 * 1024 * 1024,
            "Server HTTP 响应体过大"
        );
        decoded.extend_from_slice(&body[offset..offset + size]);
        offset += size + 2;
        ensure!(&body[offset - 2..offset] == b"\r\n", "分块响应缺少结束符");
        if size == 0 {
            break;
        }
    }
    Ok(decoded)
}
