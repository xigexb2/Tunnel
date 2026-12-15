//! 签发后按 RFC 9773 查询本次叶证书的建议续期窗口。

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode, Url, header::ACCEPT};
use serde::{Deserialize, de::DeserializeOwned};
use std::time::Duration;
use x509_parser::{
    extensions::ParsedExtension, oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER,
    parse_x509_certificate,
};

const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_JSON_BYTES: usize = 64 * 1024;
const MIN_DELAY_SECONDS: i64 = 5 * 60;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    renewal_info: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RenewalInfo {
    suggested_window: Window,
}

#[derive(Deserialize)]
struct Window {
    start: String,
    end: String,
}

/// 目录与建议查询共用一次超时预算，任何失败均保留本地续期计划。
pub(super) async fn suggested(directory: &str, certificate_pem: &str) -> Option<i64> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let (id, expires) = certificate_id(certificate_pem)?;
        if expires <= Utc::now().timestamp() + MIN_DELAY_SECONDS {
            return None;
        }
        let directory = endpoint(directory)?;
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .ok()?;
        let directory: Directory = fetch(&client, directory).await?;
        let mut url = endpoint(&directory.renewal_info)?;
        url.path_segments_mut().ok()?.pop_if_empty().push(&id);
        let info: RenewalInfo = fetch(&client, url).await?;
        select_time(info.suggested_window, expires)
    })
    .await
    .ok()?
}

/// 仅取首张证书，序列号须保留 DER 正整数的前导零字节。
fn certificate_id(pem: &str) -> Option<(String, i64)> {
    let der = rustls_pemfile::certs(&mut pem.as_bytes()).next()?.ok()?;
    let (rest, leaf) = parse_x509_certificate(&der).ok()?;
    let extension = leaf
        .get_extension_unique(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
        .ok()??;
    let ParsedExtension::AuthorityKeyIdentifier(aki) = extension.parsed_extension() else {
        return None;
    };
    let key = aki.key_identifier.as_ref()?.0;
    if !rest.is_empty() || key.is_empty() || leaf.raw_serial().is_empty() {
        return None;
    }
    let key = URL_SAFE_NO_PAD.encode(key);
    let serial = URL_SAFE_NO_PAD.encode(leaf.raw_serial());
    Some((
        format!("{key}.{serial}"),
        leaf.validity().not_after.timestamp(),
    ))
}

/// 两次请求均为匿名 HTTPS 请求，不向目录声明的地址附带账号凭据。
fn endpoint(value: &str) -> Option<Url> {
    if value.len() > 2048
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
        || value.contains(['?', '#', '\\'])
    {
        return None;
    }
    let (_, address) = value.split_once("://")?;
    let authority = address.split('/').next()?;
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return None;
    }
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https" && url.host().is_some() && url.port() != Some(0)).then_some(url)
}

/// 分块限制实际响应大小，兼容未声明内容长度的签发机构。
async fn fetch<T: DeserializeOwned>(client: &Client, url: Url) -> Option<T> {
    let mut response = client
        .get(url)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .ok()?;
    if response.status() != StatusCode::OK {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_JSON_BYTES - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

/// 只在有效窗口内均匀抽取整秒，避免大量证书在同一时刻续期。
fn select_time(window: Window, expires: i64) -> Option<i64> {
    let start = DateTime::parse_from_rfc3339(&window.start).ok()?;
    let end = DateTime::parse_from_rfc3339(&window.end).ok()?;
    let first = start.timestamp() + i64::from(start.timestamp_subsec_nanos() != 0);
    let first = first.max(Utc::now().timestamp() + MIN_DELAY_SECONDS + 1);
    let limit = end.timestamp() + i64::from(end.timestamp_subsec_nanos() != 0);
    let limit = limit.min(expires);
    if first >= limit {
        return None;
    }

    // 丢弃不能完整覆盖窗口的一段随机值，保证每个候选秒概率相同。
    let width = (limit - first) as u64;
    let threshold = width.wrapping_neg() % width;
    loop {
        let mut bytes = [0; 8];
        aws_lc_rs::rand::fill(&mut bytes).ok()?;
        let sample = u64::from_be_bytes(bytes);
        if sample >= threshold {
            return Some(first + (sample % width) as i64);
        }
    }
}
