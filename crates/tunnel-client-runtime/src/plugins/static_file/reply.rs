//! 将文件元信息、条件请求和内容编码转换为 HTTP 响应

use super::{
    directory::PublishedFile,
    range::{Multipart, Selection},
};
use async_compression::tokio::bufread::GzipEncoder;
use axum::body::Body;
use hyper::{
    Response, StatusCode, Uri,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use std::{
    io::Cursor,
    time::{Duration, SystemTime},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, BufReader, SeekFrom};
use tokio_util::io::ReaderStream;

// HTTP 日期只支持到四位年份，并且以整秒比较
const MAX_HTTP_SECONDS: u64 = 253_402_300_799;

pub(super) async fn file(file: PublishedFile, request: &HeaderMap, head: bool) -> Response<Body> {
    let modified = file
        .modified
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|time| time.as_secs())
        .filter(|seconds| *seconds <= MAX_HTTP_SECONDS);
    let encoding = Encoding::from_headers(request);
    if let Some(status) = precondition(request, modified, &encoding) {
        return file_headers(empty(status), modified);
    }
    // Range 按原文件字节定位，编码为 gzip 时发送完整表示
    let selection = if !head && encoding.accepts_identity && if_range_matches(request, modified) {
        request
            .get(header::RANGE)
            .and_then(|value| value.to_str().ok())
            .map_or(Selection::Full, |range| Selection::parse(range, file.size))
    } else {
        Selection::Full
    };
    let mut file_handle = tokio::fs::File::from_std(file.file);
    let mime = file.mime.essence_str();
    let response = match selection {
        Selection::Full => full(file_handle.take(file.size), file.size, mime, head, encoding),
        Selection::Unsatisfiable => {
            let mut response = empty(StatusCode::RANGE_NOT_SATISFIABLE);
            insert(
                response.headers_mut(),
                header::CONTENT_RANGE,
                &format!("bytes */{}", file.size),
            );
            response
        }
        Selection::Partial(mut selected) if selected.len() == 1 => {
            let range = selected.remove(0);
            if file_handle
                .seek(SeekFrom::Start(range.start))
                .await
                .is_err()
            {
                return empty(StatusCode::NOT_FOUND);
            }
            let mut response = entity(
                StatusCode::PARTIAL_CONTENT,
                Body::from_stream(ReaderStream::new(file_handle.take(range.len()))),
                Some(range.len()),
                mime,
            );
            insert(
                response.headers_mut(),
                header::CONTENT_RANGE,
                &range.content_range(file.size),
            );
            response
        }
        Selection::Partial(selected) => {
            let Some(parts) = Multipart::new(file_handle, selected, file.size, mime) else {
                return empty(StatusCode::INTERNAL_SERVER_ERROR);
            };
            let mime = parts.content_type.clone();
            let length = parts.length;
            entity(
                StatusCode::PARTIAL_CONTENT,
                parts.into_body(),
                Some(length),
                &mime,
            )
        }
    };
    file_headers(response, modified)
}

fn file_headers(mut response: Response<Body>, modified: Option<u64>) -> Response<Body> {
    let headers = response.headers_mut();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Some(seconds) = modified {
        let date = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        insert(
            headers,
            header::LAST_MODIFIED,
            &httpdate::fmt_http_date(date),
        );
    }
    response
}

fn precondition(
    headers: &HeaderMap,
    modified: Option<u64>,
    encoding: &Encoding,
) -> Option<StatusCode> {
    // 先选择可接受的表示，再判断该表示是否满足请求前提。
    if !encoding.prefer_gzip && !encoding.accepts_identity {
        return Some(StatusCode::NOT_ACCEPTABLE);
    }
    if let Some(value) = headers.get(header::IF_MATCH) {
        if value != "*" {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    } else if let Some((modified, limit)) = modified.zip(date(headers, header::IF_UNMODIFIED_SINCE))
        && modified > limit
    {
        return Some(StatusCode::PRECONDITION_FAILED);
    }
    if let Some(value) = headers.get(header::IF_NONE_MATCH) {
        return (value == "*").then_some(StatusCode::NOT_MODIFIED);
    }
    if let Some((modified, since)) = modified.zip(date(headers, header::IF_MODIFIED_SINCE))
        && modified <= since
    {
        return Some(StatusCode::NOT_MODIFIED);
    }
    None
}

fn if_range_matches(headers: &HeaderMap, modified: Option<u64>) -> bool {
    !headers.contains_key(header::IF_RANGE)
        || modified.is_some_and(|modified| date(headers, header::IF_RANGE) == Some(modified))
}

fn date(headers: &HeaderMap, name: HeaderName) -> Option<u64> {
    httpdate::parse_http_date(headers.get(name)?.to_str().ok()?)
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|time| time.as_secs())
}

pub(super) fn listing(bytes: Vec<u8>, headers: &HeaderMap, head: bool) -> Response<Body> {
    let encoding = Encoding::from_headers(headers);
    let mut response = if let Some(status) = precondition(headers, None, &encoding) {
        empty(status)
    } else {
        let length = bytes.len() as u64;
        full(
            Cursor::new(bytes),
            length,
            "text/html; charset=utf-8",
            head,
            encoding,
        )
    };
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
    );
    response
}

pub(super) fn redirect(uri: &Uri, append_slash: bool, to_index_parent: bool) -> Response<Body> {
    let source = uri.path();
    let location = if append_slash {
        format!("{source}/")
    } else if to_index_parent {
        source
            .trim_end_matches('/')
            .rsplit_once('/')
            .map_or_else(|| "/".to_owned(), |(parent, _)| format!("{parent}/"))
    } else {
        source.trim_end_matches('/').to_owned()
    };
    let location = match uri.query() {
        Some(query) => format!("{location}?{query}"),
        None => location,
    };
    let mut response = empty(StatusCode::MOVED_PERMANENTLY);
    insert(response.headers_mut(), header::LOCATION, &location);
    response
}

struct Encoding {
    prefer_gzip: bool,
    accepts_identity: bool,
}

impl Encoding {
    fn from_headers(headers: &HeaderMap) -> Self {
        let mut gzip = None;
        let mut identity = None;
        let mut wildcard = None;
        for value in headers.get_all(header::ACCEPT_ENCODING) {
            let Ok(value) = value.to_str() else { continue };
            for token in value.split(',') {
                let mut parameters = token.split(';');
                let Some(coding) = parameters.next().map(str::trim) else {
                    continue;
                };
                let weight = parameters
                    .find_map(|parameter| {
                        let (key, value) = parameter.trim().split_once('=')?;
                        key.trim()
                            .eq_ignore_ascii_case("q")
                            .then(|| quality(value.trim()))
                    })
                    .unwrap_or(1000);
                if coding.eq_ignore_ascii_case("gzip") {
                    gzip = Some(weight);
                } else if coding.eq_ignore_ascii_case("identity") {
                    identity = Some(weight);
                } else if coding == "*" {
                    wildcard = Some(weight);
                }
            }
        }
        let gzip = gzip.or(wildcard).unwrap_or(0);
        Self {
            // 请求明确给出原始表示的权重时，完整响应采用优先级更高的编码。
            prefer_gzip: gzip > 0 && gzip >= identity.unwrap_or(0),
            accepts_identity: identity.map_or(wildcard != Some(0), |weight| weight > 0),
        }
    }
}

/// 将 HTTP 编码权重换算为千分数，无效权重沿用禁用该编码的处理。
fn quality(value: &str) -> u16 {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    let digits = fraction.as_bytes();
    if digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    match whole {
        "0" => digits
            .iter()
            .zip([100, 10, 1])
            .map(|(digit, place)| u16::from(digit - b'0') * place)
            .sum(),
        "1" if digits.iter().all(|digit| *digit == b'0') => 1000,
        _ => 0,
    }
}

fn full<R: AsyncRead + Send + 'static>(
    reader: R,
    length: u64,
    mime: &str,
    head: bool,
    encoding: Encoding,
) -> Response<Body> {
    if encoding.prefer_gzip {
        let body = if head {
            Body::empty()
        } else {
            let encoder = GzipEncoder::with_quality(
                BufReader::new(reader),
                async_compression::Level::Fastest,
            );
            Body::from_stream(ReaderStream::new(encoder))
        };
        let mut response = entity(StatusCode::OK, body, None, mime);
        response
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        return response;
    }
    let body = if head {
        Body::empty()
    } else {
        Body::from_stream(ReaderStream::new(reader))
    };
    entity(StatusCode::OK, body, Some(length), mime)
}

fn entity(status: StatusCode, body: Body, length: Option<u64>, mime: &str) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if let Some(length) = length {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    insert(headers, header::CONTENT_TYPE, mime);
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn insert(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::try_from(value) {
        headers.insert(name, value);
    }
}
