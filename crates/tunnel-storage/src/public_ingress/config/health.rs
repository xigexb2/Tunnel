//! 原生映射和公网路由共享的主动健康检查配置，按回源传输协议限制可用探测。

use super::{
    PublicKind, PublicSocketProtocol, PublicSocketTarget, headers::normalize_headers, root_path,
};
use crate::{WebProxyError, normalize_public_host};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 业务目标的探测方式，与入口协议独立。
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicHealthKind {
    Tcp,
    Udp,
    Http,
    Https,
    Ws,
    Wss,
    Tls,
}

/// 业务目标的周期探测阈值及时间约束。
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicHealthCheck {
    pub kind: PublicHealthKind,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
    pub failure_threshold: u16,
    /// 从不可用状态恢复需要连续成功的次数，默认一次。
    #[serde(
        default = "default_recovery",
        skip_serializing_if = "is_default_recovery"
    )]
    pub recovery_threshold: u16,
    /// 在探测超时内增加响应耗时约束，单位为毫秒。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_latency_ms: Option<u32>,
    /// HTTP/HTTPS 请求缺省使用 GET，也可仅检查 HEAD 响应头。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// 按原始 UTF-8 字节匹配 GET 响应，最多检查正文前 64 KiB。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_not_contains: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// HTTP/HTTPS 未指定状态码时接受 200 至 399，WebSocket 固定检查升级握手。
    #[serde(default)]
    pub expected_statuses: Vec<u16>,
    /// 空字符串表示发送空 UDP 数据报。
    #[serde(default)]
    pub udp_payload_hex: String,
    /// 空字符串表示接受任意 UDP 回包。
    #[serde(default)]
    pub udp_expect_hex: String,
    /// 指定 TLS 握手的证书校验名，不改变实际拨号地址。
    #[serde(default)]
    pub server_name: Option<String>,
}

fn default_recovery() -> u16 {
    1
}

fn is_default_recovery(value: &u16) -> bool {
    *value == default_recovery()
}

impl PublicHealthCheck {
    /// 正文条件要求明文响应，运行层统一设置 Accept-Encoding 为 identity。
    pub fn has_body_conditions(&self) -> bool {
        self.body_contains.is_some() || self.body_not_contains.is_some()
    }

    pub(super) fn normalize_public(
        &mut self,
        route: PublicKind,
        targets: &[PublicSocketTarget],
    ) -> Result<()> {
        let udp = self.kind == PublicHealthKind::Udp;
        if route.is_socket() {
            ensure!(
                targets
                    .iter()
                    .all(|member| (member.protocol == PublicSocketProtocol::Udp) == udp),
                WebProxyError("健康检查协议须匹配该 WebSocket 路径的全部业务目标")
            );
        } else {
            ensure!(!udp, WebProxyError("UDP 健康检查仅适用于 UDP 业务目标"));
        }
        self.normalize()
    }

    pub(crate) fn normalize(&mut self) -> Result<()> {
        use PublicHealthKind::*;
        ensure!(
            (1..=3600).contains(&self.interval_seconds),
            WebProxyError("健康检查间隔需要 1–3600 秒")
        );
        ensure!(
            (1..=30).contains(&self.timeout_seconds)
                && self.timeout_seconds <= self.interval_seconds,
            WebProxyError("健康检查超时需要 1–30 秒且不能超过检查间隔")
        );
        ensure!(
            (1..=20).contains(&self.failure_threshold),
            WebProxyError("健康检查失败阈值需要 1–20 次")
        );
        ensure!(
            (1..=20).contains(&self.recovery_threshold),
            WebProxyError("健康检查恢复阈值需要连续成功 1–20 次")
        );
        ensure!(
            self.max_latency_ms
                .is_none_or(|limit| (1..=self.timeout_seconds * 1000).contains(&limit)),
            WebProxyError("最大响应耗时至少为 1 毫秒，且不能超过检查超时")
        );
        self.normalize_http_conditions()?;
        if let Some(name) = &mut self.server_name {
            ensure!(
                matches!(self.kind, Tls | Https | Wss),
                WebProxyError("仅 TLS、HTTPS 和 WSS 健康检查支持指定证书校验名")
            );
            let invalid = WebProxyError("健康检查证书校验名须为有效的 DNS 名称");
            *name = normalize_public_host(name).context(invalid)?;
            ensure!(
                name.rsplit('.')
                    .next()
                    .is_some_and(|label| !label.bytes().all(|b| b.is_ascii_digit())),
                WebProxyError("健康检查证书校验名不能是 IP 或纯数字后缀")
            );
        }
        if self.kind == Udp {
            for hex in [&mut self.udp_payload_hex, &mut self.udp_expect_hex] {
                ensure!(
                    hex.len() <= 2048
                        && hex.len().is_multiple_of(2)
                        && hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    WebProxyError("UDP 探测和期望报文各需偶数个十六进制字符，最多 1024 字节")
                );
                hex.make_ascii_lowercase();
            }
        } else {
            ensure!(
                self.udp_payload_hex.is_empty() && self.udp_expect_hex.is_empty(),
                WebProxyError("仅 UDP 健康检查可配置探测和期望报文")
            );
        }
        if !self.expected_statuses.is_empty() {
            ensure!(
                matches!(self.kind, Http | Https),
                WebProxyError("仅 HTTP 和 HTTPS 健康检查可设置期望状态码")
            );
            ensure!(
                self.expected_statuses.len() <= 32
                    && self
                        .expected_statuses
                        .iter()
                        .all(|status| (100..=599).contains(status)),
                WebProxyError("健康检查最多配置 32 个 100–599 的状态码")
            );
            self.expected_statuses.sort_unstable();
            ensure!(
                self.expected_statuses
                    .windows(2)
                    .all(|pair| pair[0] != pair[1]),
                WebProxyError("健康检查期望状态码重复")
            );
        }
        if matches!(self.kind, Tcp | Tls | Udp) {
            ensure!(
                self.path.is_none() && self.headers.is_empty(),
                WebProxyError("TCP、UDP 和 TLS 健康检查不支持请求路径和请求头")
            );
            return Ok(());
        }
        let path = self.path.get_or_insert_with(root_path);
        ensure!(
            path.starts_with('/')
                && !path.starts_with("//")
                && path.len() <= 512
                && path
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'#')
                && path.parse::<http::uri::PathAndQuery>().is_ok(),
            WebProxyError("健康检查路径需要有效的绝对路径，最多 512 字节")
        );
        normalize_headers(&mut self.headers).context(WebProxyError(
            "健康检查请求头无效、过长、重复或包含保留字段",
        ))?;
        ensure!(
            self.headers
                .iter()
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>()
                <= 8192,
            WebProxyError("健康检查请求头总长度超过 8192 字节")
        );
        Ok(())
    }

    fn normalize_http_conditions(&mut self) -> Result<()> {
        if !matches!(self.kind, PublicHealthKind::Http | PublicHealthKind::Https) {
            ensure!(
                self.method.is_none() && !self.has_body_conditions(),
                WebProxyError("仅 HTTP 和 HTTPS 健康检查可指定请求方法和正文条件")
            );
            return Ok(());
        }
        match self.method.as_deref() {
            None | Some("GET") => self.method = None,
            Some("HEAD") => ensure!(
                !self.has_body_conditions(),
                WebProxyError("HEAD 健康检查不能设置正文条件")
            ),
            _ => anyhow::bail!(WebProxyError("健康检查请求方法仅支持大写 GET 或 HEAD")),
        }
        if !self.has_body_conditions() {
            return Ok(());
        }
        ensure!(
            !self
                .headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("accept-encoding")),
            WebProxyError("检查响应正文时由系统设置 Accept-Encoding，请移除自定义值")
        );
        for text in [&self.body_contains, &self.body_not_contains]
            .into_iter()
            .flatten()
        {
            ensure!(
                text.len() <= 256 && !text.trim().is_empty(),
                WebProxyError("健康检查正文条件须为 1–256 个 UTF-8 字节且不能全为空白")
            );
        }
        if let (Some(required), Some(forbidden)) = (&self.body_contains, &self.body_not_contains) {
            ensure!(
                !required.contains(forbidden.as_str()),
                WebProxyError("健康检查必含文本不能包含禁用文本")
            );
        }
        Ok(())
    }
}
