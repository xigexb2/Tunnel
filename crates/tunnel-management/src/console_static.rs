//! 提供服务端二进制中的管理台文件，支持页面直达和静态资源查询。

use axum::{
    body::Bytes,
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};

pub struct ConsoleAsset {
    path: &'static str,
    mime: &'static str,
    contents: &'static [u8],
}

impl ConsoleAsset {
    pub const fn new(path: &'static str, mime: &'static str, contents: &'static [u8]) -> Self {
        Self {
            path,
            mime,
            contents,
        }
    }
}

pub(super) fn response(assets: &'static [ConsoleAsset], method: Method, path: &str) -> Response {
    if !matches!(method, Method::GET | Method::HEAD) {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, HeaderValue::from_static("GET, HEAD"))],
        )
            .into_response();
    }
    let path = if path == "/" { "/index.html" } else { path };
    let Ok(index) = assets.binary_search_by(|asset| asset.path.cmp(path)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let asset = &assets[index];
    let body = if method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from_static(asset.contents)
    };
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(asset.mime)),
            (
                header::CONTENT_LENGTH,
                HeaderValue::from(asset.contents.len()),
            ),
        ],
        body,
    )
        .into_response()
}
