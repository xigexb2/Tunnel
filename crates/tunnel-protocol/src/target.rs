//! 原生入口到业务目标的协议与数据格式。

use crate::http_headers;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const DEFAULT_IDLE_MS: u32 = 30_000;
pub const MIN_IDLE_MS: u32 = 1_000;
pub const MAX_IDLE_MS: u32 = 300_000;

/// 网关或提供端连接业务目标时使用的协议
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetProtocol {
    Tcp,
    Udp,
    Http,
    Https,
    Ws,
    Wss,
}

/// 将原生业务负载转换为 HTTP 或 WebSocket 请求时使用的数据格式
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetEncoding {
    Raw,
    Query,
    Json,
    Form,
    Multipart,
}

/// HTTP 与 WebSocket 目标使用的路径、请求方式、数据编码及头规则
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetAdapter {
    pub path: String,
    pub method: String,
    pub encoding: TargetEncoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<http_headers::Rule>,
}

/// 可省略的目标覆盖项，缺省时沿用原生入口协议和默认空闲超时
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TargetSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_protocol: Option<TargetProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_idle_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_adapter: Option<TargetAdapter>,
}

impl TargetSettings {
    /// 所有覆盖项均缺省时返回真
    pub fn is_empty(&self) -> bool {
        self.target_protocol.is_none()
            && self.target_idle_ms.is_none()
            && self.target_adapter.is_none()
    }

    /// 返回生效的业务目标空闲超时，单位为毫秒
    pub fn idle_ms(&self) -> u32 {
        self.target_idle_ms.unwrap_or(DEFAULT_IDLE_MS)
    }

    /// 从显式覆盖或入口类型取得连接下游的实际协议
    pub fn protocol(&self, ingress: crate::Kind) -> TargetProtocol {
        self.target_protocol.unwrap_or(match ingress {
            crate::Kind::Tcp => TargetProtocol::Tcp,
            crate::Kind::Udp => TargetProtocol::Udp,
        })
    }

    /// 校验超时范围和目标协议是否允许下发请求格式
    pub fn validate(&self, ingress: crate::Kind) -> Result<()> {
        let protocol = self.protocol(ingress);
        ensure!(
            self.target_idle_ms
                .is_none_or(|value| (MIN_IDLE_MS..=MAX_IDLE_MS).contains(&value)),
            "目标空闲超时须为 1000 至 300000 毫秒"
        );
        match (protocol, &self.target_adapter) {
            (TargetProtocol::Tcp | TargetProtocol::Udp, None) => Ok(()),
            (
                TargetProtocol::Http
                | TargetProtocol::Https
                | TargetProtocol::Ws
                | TargetProtocol::Wss,
                Some(adapter),
            ) => adapter.validate(protocol),
            _ => anyhow::bail!("目标请求格式与协议不匹配"),
        }
    }
}

impl TargetAdapter {
    /// 判断构造下游请求是否需要保留原生业务源地址
    pub fn uses_source(&self) -> bool {
        self.request_headers.iter().any(|header| {
            matches!(
                header.source,
                http_headers::Source::SourceIp | http_headers::Source::SourcePort
            )
        })
    }

    fn validate(&self, protocol: TargetProtocol) -> Result<()> {
        http_headers::validate(
            &self.request_headers,
            http_headers::Destination::TargetRequest,
        )?;
        ensure!(
            self.path.starts_with('/')
                && !self.path.starts_with("//")
                && self.path.len() <= 1024
                && self
                    .path
                    .bytes()
                    .all(|byte| (b'!'..=b'~').contains(&byte) && !matches!(byte, b'#' | b'\\')),
            "目标路径须为 / 开头的路径，可包含查询参数"
        );
        if matches!(protocol, TargetProtocol::Ws | TargetProtocol::Wss) {
            ensure!(
                self.method == "GET" && self.encoding == TargetEncoding::Raw && self.key.is_none(),
                "WebSocket 目标仅使用 GET 握手与原始二进制帧"
            );
            return Ok(());
        }
        ensure!(
            matches!(
                self.method.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            ),
            "目标 HTTP 请求方法无效"
        );
        ensure!(
            !matches!(self.method.as_str(), "GET" | "HEAD")
                || self.encoding == TargetEncoding::Query,
            "GET 和 HEAD 必须通过查询参数传递数据"
        );
        ensure!(
            match (&self.encoding, &self.key) {
                (TargetEncoding::Raw, None) => true,
                (TargetEncoding::Raw, Some(_)) | (_, None) => false,
                (_, Some(key)) =>
                    !key.is_empty()
                        && key.len() <= 64
                        && key.bytes().all(|byte| byte.is_ascii_alphanumeric()
                            || matches!(byte, b'_' | b'-' | b'.')),
            },
            "非原始格式须配置有效的参数名"
        );
        Ok(())
    }
}
