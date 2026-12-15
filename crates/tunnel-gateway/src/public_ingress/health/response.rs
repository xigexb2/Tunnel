//! 有界读取探测正文，跨帧匹配 UTF-8 字节，不缓存业务响应或输出内容。

use super::probe::ProbeError;
use http_body_util::BodyExt;
use hyper::{Response, body::Incoming, header::CONTENT_ENCODING};
use tunnel_storage::PublicHealthCheck;

const MAX_BODY: usize = 64 * 1024;

/// 用前缀表保留跨帧的部分匹配，避免小分片反复扫描整段正文。
struct Matcher<'a> {
    needle: &'a [u8],
    prefix: Vec<usize>,
    matched: usize,
}

impl<'a> Matcher<'a> {
    fn new(text: &'a str) -> Self {
        let needle = text.as_bytes();
        let mut prefix = vec![0; needle.len()];
        let mut length = 0;
        for i in 1..needle.len() {
            while length > 0 && needle[i] != needle[length] {
                length = prefix[length - 1];
            }
            if needle[i] == needle[length] {
                length += 1;
            }
            prefix[i] = length;
        }
        Self {
            needle,
            prefix,
            matched: 0,
        }
    }

    fn found(&mut self, bytes: &[u8]) -> bool {
        if self.matched == self.needle.len() {
            return true;
        }
        for &byte in bytes {
            while self.matched > 0 && self.needle[self.matched] != byte {
                self.matched = self.prefix[self.matched - 1];
            }
            if self.needle[self.matched] == byte {
                self.matched += 1;
                if self.matched == self.needle.len() {
                    return true;
                }
            }
        }
        false
    }
}

pub(super) async fn inspect(
    response: Response<Incoming>,
    check: &PublicHealthCheck,
) -> Result<(), ProbeError> {
    let status = response.status();
    let error = |reason| ProbeError::Body(status, reason);
    if response
        .headers()
        .get_all(CONTENT_ENCODING)
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(error("unsupported_content_encoding"));
    }
    let mut required = check.body_contains.as_deref().map(Matcher::new);
    let mut forbidden = check.body_not_contains.as_deref().map(Matcher::new);
    let mut remaining = MAX_BODY;
    let mut body = response.into_body();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| error("invalid_http_body"))?;
        let Some(data) = frame.data_ref() else {
            continue;
        };
        let bytes = &data[..data.len().min(remaining)];
        remaining -= bytes.len();
        if forbidden.as_mut().is_some_and(|m| m.found(bytes)) {
            return Err(error("body_forbidden"));
        }
        if required.as_mut().is_some_and(|m| m.found(bytes)) {
            required = None;
            // 仅有必含条件时已能确认成功，不等待长连接继续发送内容。
            if forbidden.is_none() {
                return Ok(());
            }
        }
        if bytes.len() < data.len() {
            return Err(error("body_too_large"));
        }
    }
    if required.is_some() {
        return Err(error("body_mismatch"));
    }
    Ok(())
}
