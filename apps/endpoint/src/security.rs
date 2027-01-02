//! Endpoint 入口的安全组和 WAF 执行链。

use anyhow::{Context, Result, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::Arc,
};
use tunnel_protocol::endpoint_ingress::{Kind, RouteSecurity, SecurityAction, SecurityRule};
use tunnel_waf::{Engine, Limits, WafMode};

pub(crate) const MAX_HTTP_HEADERS: usize = 64 * 1024;

/// 入口安全快照随监听器替换，单次连接不再解析网段或比较协议文本。
#[derive(Clone)]
pub(crate) struct EndpointSecurity {
    groups: Arc<[Group]>,
    waf: Option<Arc<Engine>>,
}

struct Group {
    default: SecurityAction,
    rules: Vec<Rule>,
}

struct Rule {
    ports: RangeInclusive<u16>,
    source: Source,
    action: SecurityAction,
}

enum Source {
    Address(IpAddr),
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
    Geo,
}

enum Decision {
    Local(SecurityAction),
    Server,
}

impl EndpointSecurity {
    /// 编译入口安全组和 WAF，拒绝将 HTTP 检查用于原始字节协议。
    pub(crate) fn new(kind: Kind, security: Option<&RouteSecurity>) -> Result<Self> {
        let protocol = match kind {
            Kind::Tcp | Kind::Tls => "tcp",
            Kind::Udp | Kind::TlsUdp | Kind::Quic => "udp",
            Kind::Http | Kind::Ws => "http",
            Kind::Https | Kind::Wss | Kind::Http3 => "https",
        };
        let mut groups = Vec::new();
        let rules = security.map_or(&[][..], |value| value.security_rules.as_slice());
        for chunk in rules.chunk_by(|a, b| a.group == b.group) {
            ensure!(
                usize::from(chunk[0].group) == groups.len(),
                "入口安全组序号不连续"
            );
            groups.push(Group::compile(chunk, protocol)?);
        }
        let waf = security
            .and_then(|value| value.waf_policy.as_ref())
            .map(|policy| {
                ensure!(
                    is_http_kind(kind),
                    "Endpoint WAF 仅支持 HTTP、HTTPS、HTTP/3、WS 和 WSS"
                );
                let mode = if policy.detect_only {
                    WafMode::Detect
                } else {
                    WafMode::Block
                };
                let limits = Limits {
                    max_header_bytes: policy.max_header_bytes,
                    max_body_bytes: policy.max_body_bytes,
                    request_timeout_ms: policy.request_timeout_ms,
                };
                let engine = Engine::new(mode, limits, policy.seclang.clone())
                    .context("编译 Endpoint WAF 策略失败")?;
                Ok::<_, anyhow::Error>(Arc::new(engine))
            })
            .transpose()?;
        Ok(Self {
            groups: groups.into(),
            waf,
        })
    }

    pub(crate) fn engine(&self) -> Option<&Engine> {
        self.waf.as_deref()
    }

    /// 每组取首条匹配或默认动作。服务端对直连和中继均须以原始来源再次授权。
    pub(crate) fn allows(&self, peer: SocketAddr, local_port: u16) -> bool {
        let ip = peer.ip().to_canonical();
        for (index, group) in self.groups.iter().enumerate() {
            match group.evaluate(ip, local_port) {
                Decision::Local(SecurityAction::Allow) => {}
                Decision::Local(SecurityAction::Deny) => {
                    tracing::info!(target: "tunnel_endpoint::security", %peer, local_port,
                        group = index + 1, status = "rejected", "Endpoint 安全组拦截入口访问");
                    return false;
                }
                Decision::Server => {
                    tracing::debug!(target: "tunnel_endpoint::security", %peer, local_port,
                        group = index + 1, status = "pending", "入口地理规则待服务端授权");
                }
            }
        }
        true
    }
}

impl Group {
    fn compile(rules: &[SecurityRule], protocol: &str) -> Result<Self> {
        let default = rules[0].default_action;
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            ensure!(rule.default_action == default, "入口安全组默认动作不一致");
            let source = Source::compile(&rule.cidr)?;
            if let Some(value) = &rule.protocol {
                ensure!(
                    matches!(
                        value.as_str(),
                        "tcp" | "udp" | "http" | "https" | "tcpmux" | "stcp" | "sudp" | "xtcp"
                    ),
                    "入口安全组协议无效"
                );
                if value != protocol {
                    continue;
                }
            }
            // Config::validate 已校验端口上下限。省略结束端口时只匹配单个端口。
            let ports = rule
                .port_start
                .map_or(1..=u16::MAX, |start| start..=rule.port_end.unwrap_or(start));
            compiled.push(Rule {
                ports,
                source,
                action: rule.action,
            });
        }
        Ok(Self {
            default,
            rules: compiled,
        })
    }

    fn evaluate(&self, ip: IpAddr, port: u16) -> Decision {
        for rule in &self.rules {
            if !rule.ports.contains(&port) {
                continue;
            }
            let matches = match (&rule.source, ip) {
                (Source::Address(expected), ip) => *expected == ip,
                (Source::V4 { network, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == *network,
                (Source::V6 { network, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *network,
                // GeoX 快照由服务端维护，不能跳过地理规则后再用低优先级规则提前判决。
                (Source::Geo, _) => return Decision::Server,
                _ => false,
            };
            if matches {
                return Decision::Local(rule.action);
            }
        }
        Decision::Local(self.default)
    }
}

impl Source {
    /// 服务端统一将简写网段、映射地址和地理选择器转换为规范形式。
    fn compile(value: &str) -> Result<Self> {
        if let Some(code) = value.strip_prefix("GEOIP,") {
            let code = code.strip_prefix('!').unwrap_or(code);
            ensure!(
                (1..=64).contains(&code.len())
                    && code
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
                "入口安全组地理规则无效"
            );
            return Ok(Self::Geo);
        }
        if let Some(asn) = value.strip_prefix("IP-ASN,") {
            ensure!(asn.parse::<u32>()? != 0, "入口安全组 ASN 无效");
            return Ok(Self::Geo);
        }
        let Some((network, prefix)) = value.split_once('/') else {
            return Ok(Self::Address(value.parse::<IpAddr>()?.to_canonical()));
        };
        let prefix = prefix.parse::<u8>()?;
        match network.parse::<IpAddr>()? {
            IpAddr::V4(ip) => {
                ensure!(prefix <= 32, "入口安全组 IPv4 前缀无效");
                let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
                Ok(Self::V4 {
                    network: u32::from(ip) & mask,
                    mask,
                })
            }
            IpAddr::V6(ip) => {
                ensure!(prefix <= 128, "入口安全组 IPv6 前缀无效");
                let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
                Ok(Self::V6 {
                    network: u128::from(ip) & mask,
                    mask,
                })
            }
        }
    }
}

pub(crate) fn is_http_kind(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Http | Kind::Https | Kind::Http3 | Kind::Ws | Kind::Wss
    )
}

/// 主机名大小写不敏感。只有显式合法端口允许附加到主机名之后。
pub(crate) fn validate_host(actual: &str, expected: &str) -> Result<()> {
    let authority = actual.parse::<hyper::http::uri::Authority>()?;
    let host = authority.host();
    ensure!(
        !actual.contains(['@', '%'])
            && (host.len() == actual.len() || authority.port_u16().is_some_and(|port| port != 0))
            && host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(expected.trim_end_matches('.')),
        "Endpoint HTTP Host 与入口配置不匹配"
    );
    Ok(())
}

/// 与公网入口使用相同的路径解码规则，拒绝跨层匹配、重复分隔符和编码点段。
pub(crate) fn validate_route_path(path: &str, prefix: &str) -> Result<()> {
    let path = if path == "*" { "/" } else { path };
    ensure!(path.starts_with('/') && path.len() <= 4096, "HTTP 路径无效");
    let mut canonical = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    let hex = |x: u8| (x as char).to_digit(16).map(|n| n as u8);
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().and_then(hex).context("路径编码无效")?;
            let low = bytes.next().and_then(hex).context("路径编码无效")?;
            let decoded = (high << 4) | low;
            ensure!(
                decoded.is_ascii_alphanumeric() || b"-_.~".contains(&decoded),
                "路径含编码的保留字符"
            );
            canonical.push(decoded);
        } else {
            ensure!(byte != b'\\' && !byte.is_ascii_control(), "路径字符无效");
            canonical.push(byte);
        }
    }
    let path = std::str::from_utf8(&canonical)?;
    ensure!(
        !path.contains("//") && !path.split('/').any(|part| matches!(part, "." | "..")),
        "路径包含歧义层次"
    );
    ensure!(
        path.strip_prefix(prefix)
            .is_some_and(|rest| prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/')),
        "请求路径与入口不匹配"
    );
    Ok(())
}
