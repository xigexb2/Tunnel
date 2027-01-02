//! Endpoint 入口的安全组和 WAF 执行链。

use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tunnel_protocol::endpoint_ingress::{Kind, RouteSecurity, SecurityAction, SecurityRule};
use tunnel_waf::{Decision, Engine, Header, Limits, Request as WafRequest, WafMode};

const MAX_HTTP_HEADERS: usize = 64 * 1024;
const MAX_HTTP_FIELDS: usize = 128;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Endpoint 入口的不可变安全快照。
#[derive(Clone)]
pub(crate) struct EndpointSecurity {
    rules: Arc<Vec<SecurityRule>>,
    waf: Option<Arc<Engine>>,
    kind: Kind,
}

impl EndpointSecurity {
    /// 编译入口 WAF，并拒绝把 HTTP WAF 配置误用于原始字节协议。
    pub(crate) fn new(kind: Kind, security: Option<&RouteSecurity>) -> Result<Self> {
        let rules = security
            .map(|value| value.security_rules.clone())
            .unwrap_or_default();
        let waf = security
            .and_then(|value| value.waf_policy.as_deref())
            .filter(|value| !value.trim().is_empty())
            .map(|policy| {
                ensure!(
                    is_http_kind(kind),
                    "Endpoint WAF 仅支持 HTTP、HTTPS、WS 和 WSS"
                );
                let engine = Engine::new(WafMode::Block, Limits::default(), policy.to_owned())
                    .context("编译 Endpoint WAF 策略失败")?;
                Ok::<_, anyhow::Error>(Arc::new(engine))
            })
            .transpose()?;
        Ok(Self {
            rules: Arc::new(rules),
            waf,
            kind,
        })
    }

    pub(crate) fn has_waf(&self) -> bool {
        self.waf.is_some()
    }

    /// 按规则顺序执行入口安全组。没有配置规则时允许所有来源。
    pub(crate) fn allows(&self, peer: SocketAddr) -> bool {
        let Some(rule) = self.rules.iter().find(|rule| {
            cidr_contains(&rule.cidr, peer.ip())
                && rule
                    .protocol
                    .as_deref()
                    .is_none_or(|value| protocol_matches(value, self.kind))
        }) else {
            return self.rules.is_empty();
        };
        rule.action == SecurityAction::Allow
    }

    /// 读取并检查首个 HTTP 请求，返回必须原样转发的预读数据。
    ///
    /// 入口在安全检查完成前不会建立服务端访问通道。请求体按 WAF 预算有界读取，
    /// 分块请求体会被拒绝，避免只检查头部而让攻击载荷绕过规则。
    pub(crate) async fn inspect_http<R>(
        &self,
        reader: &mut R,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> Result<Vec<u8>>
    where
        R: AsyncRead + Unpin,
    {
        let waf = self.waf.as_ref().context("Endpoint WAF 未启用")?;
        let mut bytes = read_http_request(
            reader,
            waf.limits().max_header_bytes,
            waf.limits().max_body_bytes,
        )
        .await?;
        let header_end = header_end(&bytes).context("Endpoint HTTP 请求头不完整")?;
        let (method, path, headers, body_length, chunked) = parse_request(&bytes[..header_end])?;
        ensure!(!chunked, "Endpoint WAF 不支持分块请求体");
        let body_end = header_end
            .checked_add(body_length)
            .context("Endpoint HTTP 请求体长度溢出")?;
        ensure!(
            body_length <= waf.limits().max_body_bytes,
            "Endpoint HTTP 请求体超过 WAF 预算"
        );
        while bytes.len() < body_end {
            let remaining = body_end - bytes.len();
            let mut chunk = vec![0_u8; remaining.min(16 * 1024)];
            let read = tokio::time::timeout(HTTP_READ_TIMEOUT, reader.read(&mut chunk))
                .await
                .context("Endpoint HTTP 请求体读取超时")??;
            ensure!(read != 0, "Endpoint HTTP 请求体提前结束");
            bytes.extend_from_slice(&chunk[..read]);
        }
        let body = &bytes[header_end..body_end];
        let protocol = "HTTP/1.1";
        let remote_addr = peer.ip().to_string();
        let server_addr = local.ip().to_string();
        let request = WafRequest {
            method: &method,
            path: &path,
            protocol,
            headers: &headers,
            body,
            remote_addr: Some(&remote_addr),
            remote_port: Some(peer.port()),
            server_addr: Some(&server_addr),
            server_port: Some(local.port()),
            response: None,
        };
        let decision = tokio::task::block_in_place(|| waf.inspect(request))
            .context("执行 Endpoint WAF 检查失败")?;
        match decision {
            Decision::Block(findings) => {
                let rule_ids = findings
                    .iter()
                    .map(|finding| finding.rule_id.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                tracing::info!(target: "tunnel_endpoint::security", peer = %peer, local = %local,
                    security_layer = "waf", action = "block", rule_ids = %rule_ids,
                    status = "rejected", "Endpoint 入口请求被 WAF 拦截");
                bail!("Endpoint WAF 拒绝请求")
            }
            Decision::Detect(findings) => {
                tracing::info!(target: "tunnel_endpoint::security", peer = %peer, local = %local,
                    security_layer = "waf", action = "detect", findings = findings.len(),
                    status = "allowed", "Endpoint WAF 检测到规则匹配");
            }
            Decision::Allow => {
                tracing::debug!(target: "tunnel_endpoint::security", peer = %peer, local = %local,
                    security_layer = "waf", action = "allow", status = "success",
                    "Endpoint WAF 请求检查通过");
            }
        }
        Ok(std::mem::take(&mut bytes))
    }
}

pub(crate) fn is_http_kind(kind: Kind) -> bool {
    matches!(kind, Kind::Http | Kind::Https | Kind::Ws | Kind::Wss)
}

fn protocol_matches(value: &str, kind: Kind) -> bool {
    let value = value.trim().to_ascii_lowercase();
    match kind {
        Kind::Tcp => value == "tcp",
        Kind::Udp | Kind::TlsUdp => value == "udp",
        Kind::Tls => value == "tls" || value == "tcp",
        Kind::Http => value == "http" || value == "tcp",
        Kind::Https => value == "https" || value == "http" || value == "tcp",
        Kind::Http3 => value == "http3" || value == "quic" || value == "udp",
        Kind::Ws => value == "ws" || value == "http" || value == "tcp",
        Kind::Wss => value == "wss" || value == "https" || value == "http" || value == "tcp",
        Kind::Quic => value == "quic" || value == "udp",
    }
}

async fn read_http_request<R>(
    reader: &mut R,
    max_headers: usize,
    max_body: usize,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut bytes = Vec::with_capacity(8192);
    let mut chunk = [0_u8; 4096];
    loop {
        let read = tokio::time::timeout(HTTP_READ_TIMEOUT, reader.read(&mut chunk))
            .await
            .context("Endpoint HTTP 请求头读取超时")??;
        ensure!(read != 0, "Endpoint HTTP 请求提前关闭");
        bytes.extend_from_slice(&chunk[..read]);
        ensure!(
            bytes.len() <= max_headers.saturating_add(max_body),
            "Endpoint HTTP 请求超过 WAF 预算"
        );
        if let Some(end) = header_end(&bytes) {
            ensure!(end <= max_headers, "Endpoint HTTP 请求头超过 WAF 预算");
            return Ok(bytes);
        }
        ensure!(
            bytes.len() <= max_headers,
            "Endpoint HTTP 请求头超过 WAF 预算"
        );
    }
}

fn parse_request(head: &[u8]) -> Result<(String, String, Vec<Header>, usize, bool)> {
    let mut fields = [httparse::EMPTY_HEADER; MAX_HTTP_FIELDS];
    let mut request = httparse::Request::new(&mut fields);
    let end = match request.parse(head).context("解析 Endpoint HTTP 请求")? {
        httparse::Status::Complete(end) => end,
        httparse::Status::Partial => bail!("Endpoint HTTP 请求头不完整"),
    };
    ensure!(end == head.len(), "Endpoint HTTP 请求头包含未解析数据");
    let method = request
        .method
        .context("Endpoint HTTP 请求缺少方法")?
        .to_owned();
    let path = request
        .path
        .context("Endpoint HTTP 请求缺少路径")?
        .to_owned();
    let mut headers = Vec::with_capacity(request.headers.len());
    let mut body_length = 0_usize;
    let mut chunked = false;
    for field in request.headers.iter() {
        let value = std::str::from_utf8(field.value).context("Endpoint HTTP 请求头不是 UTF-8")?;
        if field.name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .trim()
                .parse::<u64>()
                .context("Endpoint Content-Length 无效")?;
            body_length =
                usize::try_from(parsed).context("Endpoint Content-Length 超出平台范围")?;
        }
        if field.name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
        headers.push(Header {
            name: field.name.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok((method, path, headers, body_length, chunked))
}

fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn cidr_contains(cidr: &str, address: IpAddr) -> bool {
    let Some((network, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<IpAddr>(), prefix.parse::<u8>()) else {
        return false;
    };
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}
