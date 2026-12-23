//! WAF HTTP 输入边界和预算校验。

use crate::Header;
use anyhow::{Result, ensure};

pub(super) fn http_version(protocol: &str) -> Result<&str> {
    let version = protocol.strip_prefix("HTTP/").unwrap_or(protocol);
    ensure!(
        matches!(version, "0.9" | "1.0" | "1.1" | "2" | "2.0" | "3" | "3.0"),
        "WAF HTTP 协议版本无效"
    );
    Ok(version)
}

pub(super) fn response_protocol(protocol: &str) -> Result<&str> {
    let version = http_version(protocol)?;
    if protocol.starts_with("HTTP/") {
        Ok(protocol)
    } else {
        Ok(match version {
            "0.9" => "HTTP/0.9",
            "1.0" => "HTTP/1.0",
            "1.1" => "HTTP/1.1",
            "2" => "HTTP/2",
            "2.0" => "HTTP/2.0",
            "3" => "HTTP/3",
            "3.0" => "HTTP/3.0",
            _ => unreachable!("http_version 已经完成版本校验"),
        })
    }
}

pub(super) fn validate_method(method: &str) -> Result<()> {
    ensure!(
        !method.is_empty() && method.as_bytes().iter().copied().all(is_token),
        "WAF HTTP 方法无效"
    );
    Ok(())
}

pub(super) fn validate_request_target(target: &str) -> Result<()> {
    ensure!(!target.is_empty(), "WAF 请求目标不能为空");
    ensure!(
        target
            .as_bytes()
            .iter()
            .copied()
            .all(|byte| byte >= 0x21 && byte != 0x7f),
        "WAF 请求目标包含非法控制字符"
    );
    Ok(())
}

fn is_token(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'..=b'\'' | b'*'..=b'+' | b'-'..=b'9' | b'A'..=b'Z' | b'^' | b'_'
            | b'`' | b'a'..=b'z' | b'|' | b'~'
    )
}

fn is_field_value_byte(byte: u8) -> bool {
    byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80
}

pub(super) fn validate_headers(headers: &[Header], kind: &str) -> Result<usize> {
    for header in headers {
        ensure!(!header.name.is_empty(), "WAF {}头部名称不能为空", kind);
        ensure!(
            header.name.as_bytes().iter().copied().all(is_token),
            "WAF {}头部名称无效",
            kind
        );
        ensure!(
            header
                .value
                .as_bytes()
                .iter()
                .copied()
                .all(is_field_value_byte),
            "WAF {}头部值包含非法控制字符",
            kind
        );
    }
    header_bytes(headers)
}

pub(super) fn header_bytes(headers: &[Header]) -> Result<usize> {
    headers
        .iter()
        .try_fold(0usize, |total, header| {
            total
                .checked_add(header.name.len())
                .and_then(|value| value.checked_add(header.value.len()))
                .and_then(|value| value.checked_add(4))
        })
        .ok_or_else(|| anyhow::anyhow!("WAF 请求头预算计算溢出"))
}
