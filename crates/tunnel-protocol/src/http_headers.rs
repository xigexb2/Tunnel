//! 管理 Web 转发的自定义头，统一校验字段、求值来源和写入范围。

use anyhow::{Context, Result, ensure};
use http::{HeaderMap, HeaderName, HeaderValue, header::HOST, uri::Authority};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt, net::SocketAddr};

pub mod hooks;

const MAX_RESOLVED_HEADERS: usize = 96;
const MAX_RESOLVED_HEADER_BYTES: usize = 32 * 1024;

/// 头值取自固定文本、原始请求或实际业务接入的源地址
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Fixed,
    RequestHeader,
    SourceIp,
    SourcePort,
}

/// 自定义头改写规则，调试输出省略可能含敏感信息的值
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub source: Source,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
}

impl fmt::Debug for Rule {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("Rule")
            .field("name", &self.name)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// 应用规则的转发方向，决定允许设置和引用的头
#[derive(Clone, Copy)]
pub enum Destination {
    TargetRequest,
    ProxyRequest,
    ProxyResponse,
}

impl Destination {
    fn accepts(self, name: &HeaderName, source: Source) -> bool {
        let name = name.as_str();
        if name == "host" {
            return !matches!(self, Self::ProxyResponse);
        }
        if name == "x-real-ip" {
            return !matches!(self, Self::ProxyResponse) && source == Source::SourceIp;
        }
        !connection_field(name)
            && name != "forwarded"
            && !name.starts_with("x-forwarded-")
            && !name.starts_with(hooks::HEADER_PREFIX)
    }
}

fn connection_field(name: &str) -> bool {
    matches!(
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
            | "expect"
    ) || name.starts_with("sec-websocket-")
}

fn header_name(raw: &str) -> Result<HeaderName> {
    ensure!(raw.len() <= 64, "HTTP 头名称最长为 64 字节");
    HeaderName::from_bytes(raw.as_bytes()).context("HTTP 头名称无效")
}

fn validate_host(value: &HeaderValue) -> Result<()> {
    let authority: Authority = value
        .to_str()?
        .parse()
        .context("Host 须填写主机名和可选端口")?;
    ensure!(
        !authority.as_str().contains('@')
            && (authority.as_str() == authority.host()
                || authority.port_u16().is_some_and(|port| port > 0)),
        "Host 须填写主机名和可选端口"
    );
    Ok(())
}

/// 写入配置前校验每个方向的规则数量、字段权限、值格式和重复名称
pub fn validate(rules: &[Rule], destination: Destination) -> Result<()> {
    ensure!(rules.len() <= 24, "每个方向最多配置 24 个 HTTP 头");
    let mut names = HashSet::with_capacity(rules.len());
    for rule in rules {
        let name = header_name(&rule.name)?;
        ensure!(
            destination.accepts(&name, rule.source),
            "此 HTTP 头由协议或网关管理"
        );
        match rule.source {
            Source::Fixed => {
                ensure!(rule.value.len() <= 1024, "HTTP 头值最长为 1024 字节");
                let value = HeaderValue::from_str(&rule.value).context("HTTP 头值无效")?;
                if name == HOST {
                    validate_host(&value)?;
                }
            }
            Source::RequestHeader => {
                ensure!(
                    !matches!(destination, Destination::TargetRequest),
                    "字节流与数据报入口没有原始 HTTP 请求头"
                );
                let input = header_name(&rule.value)?;
                ensure!(!connection_field(input.as_str()), "不可引用连接控制头");
            }
            Source::SourceIp | Source::SourcePort => {
                ensure!(
                    rule.value.is_empty() && name != HOST,
                    "来源 IP 或端口规则无需填写值"
                );
            }
        }
        ensure!(names.insert(name), "HTTP 头名称重复");
    }
    Ok(())
}

/// 按原始请求一次求值，防止规则互相引用改写后的值
///
/// 需要来源地址的规则缺少地址时返回错误，每个输出值都计入总量限制
pub fn resolve(
    rules: &[Rule],
    original: &HeaderMap,
    source: Option<SocketAddr>,
) -> Result<HeaderMap> {
    let mut resolved = HeaderMap::new();
    let mut bytes_left = MAX_RESOLVED_HEADER_BYTES;
    for rule in rules {
        let name = header_name(&rule.name)?;
        match rule.source {
            Source::Fixed => append(
                &mut resolved,
                &mut bytes_left,
                name,
                HeaderValue::from_str(&rule.value)?,
            )?,
            Source::RequestHeader => {
                let input = header_name(&rule.value)?;
                let sensitive = credentials(&input);
                let values = original.get_all(input);
                if name == HOST {
                    ensure!(values.iter().count() <= 1, "Host 只能引用单个请求头值");
                }
                for value in values {
                    let mut value = value.clone();
                    if sensitive {
                        value.set_sensitive(true);
                    }
                    append(&mut resolved, &mut bytes_left, name.clone(), value)?;
                }
            }
            Source::SourceIp | Source::SourcePort => {
                let endpoint = source.context("缺少实际业务接入地址")?;
                let value = if rule.source == Source::SourceIp {
                    endpoint.ip().to_string()
                } else {
                    endpoint.port().to_string()
                };
                append(
                    &mut resolved,
                    &mut bytes_left,
                    name,
                    HeaderValue::from_str(&value)?,
                )?;
            }
        }
    }
    Ok(resolved)
}

fn append(
    headers: &mut HeaderMap,
    bytes_left: &mut usize,
    name: HeaderName,
    mut value: HeaderValue,
) -> Result<()> {
    // 原始同名头可有多个值，每份输出都计入本方向的大小及字段数。
    ensure!(
        headers.len() < MAX_RESOLVED_HEADERS,
        "转发 HTTP 头字段数超限"
    );
    *bytes_left = bytes_left
        .checked_sub(name.as_str().len() + value.len() + 4)
        .context("转发 HTTP 头总大小超限")?;
    if name == HOST {
        validate_host(&value)?;
    }
    if credentials(&name) {
        value.set_sensitive(true);
    }
    headers.append(name, value);
    Ok(())
}

fn credentials(name: &HeaderName) -> bool {
    matches!(name.as_str(), "authorization" | "cookie" | "set-cookie")
}

/// 规则提供一个或多个值时替换对应字段。原请求缺少引用字段时保留现有值。
pub fn apply(headers: &mut HeaderMap, resolved: HeaderMap) {
    headers.extend(resolved);
}
