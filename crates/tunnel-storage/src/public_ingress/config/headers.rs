//! 校验公网代理允许改写的 HTTP 头。

use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

pub(super) fn normalize_headers(headers: &mut BTreeMap<String, String>) -> Result<()> {
    ensure!(headers.len() <= 24, "单个方向最多支持 24 个改写头");
    let mut normalized = BTreeMap::new();
    for (name, value) in std::mem::take(headers) {
        let name = http::HeaderName::from_bytes(name.as_bytes()).context("改写头名称无效")?;
        let name = name.as_str();
        ensure!(
            !matches!(
                name,
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "content-length"
                    | "host"
                    | "forwarded"
                    | "authorization"
            ) && !name.starts_with("x-forwarded-")
                && !name.starts_with("sec-websocket-"),
            "不允许改写连接控制、认证、握手或来源头"
        );
        ensure!(value.len() <= 1024 && name.len() <= 64, "改写头过长");
        http::HeaderValue::from_str(&value).context("改写头内容无效")?;
        ensure!(
            normalized.insert(name.into(), value).is_none(),
            "改写头重复"
        );
    }
    *headers = normalized;
    Ok(())
}
