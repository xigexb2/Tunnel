//! Web 反向代理的可选运行参数，仅在保存路由时校验并规范化。

use super::{PublicKind, PublicRouteConfig, normalize_public_host};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tunnel_protocol::http_headers::{self, Destination, Rule, Source};

/// 可直接返回管理端的固定错误，禁止拼入原始请求头及回源地址。
#[derive(Debug)]
pub struct WebProxyError(pub &'static str);

impl std::fmt::Display for WebProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for WebProxyError {}

/// 按大小写敏感的字面前缀改写回源响应的 Location。
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebProxyRedirect {
    pub from: String,
    pub to: String,
}

/// 每项未配置时沿用网关默认行为，超时单位为毫秒，请求体上限单位为字节。
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebProxyOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_timeout_ms: Option<u64>,
    /// 显式指定 0 表示不限制请求体大小。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_max_body_size: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hide_headers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub clear_request_headers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_mode: Option<String>,
    /// 仅覆盖回源 TLS 的身份校验名和 SNI，不影响拨号地址。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssl_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect: Option<WebProxyRedirect>,
}

impl PublicRouteConfig {
    pub(super) fn normalize_web_proxy(&mut self) -> Result<()> {
        let Some(options) = self.web_proxy.as_mut() else {
            return Ok(());
        };
        ensure!(
            self.kind == PublicKind::Http,
            WebProxyError("仅 Web 反向代理支持回源参数")
        );
        for timeout in [
            options.connect_timeout_ms,
            options.read_timeout_ms,
            options.send_timeout_ms,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                (100..=86_400_000).contains(&timeout),
                WebProxyError("连接、读取和发送超时须在 100–86400000 毫秒内")
            );
        }
        ensure!(
            matches!(
                options.host_mode.as_deref(),
                None | Some("original" | "domain" | "proxy")
            ),
            WebProxyError("Host 模式仅支持 original、domain 和 proxy")
        );
        if let Some(name) = &mut options.ssl_name {
            let invalid = "回源 TLS 校验名须为有效的 DNS 名称，不接受 IP 地址、端口或通配符";
            *name = normalize_public_host(name).context(WebProxyError(invalid))?;
            // TLS 的 DNS 名称不允许最后一个标签全为数字。
            ensure!(
                name.rsplit('.')
                    .next()
                    .is_some_and(|label| !label.bytes().all(|b| b.is_ascii_digit())),
                WebProxyError(invalid)
            );
        }
        normalize_header_list(&mut options.hide_headers)?;
        normalize_header_list(&mut options.clear_request_headers)?;
        if let Some(rule) = &options.redirect {
            ensure!(
                !rule.from.trim().is_empty(),
                WebProxyError("Location 匹配前缀不能为空")
            );
            for value in [&rule.from, &rule.to] {
                ensure!(
                    !value.chars().any(char::is_control)
                        && http::HeaderValue::from_str(value).is_ok(),
                    WebProxyError("Location 前缀不能包含换行或其他控制字符")
                );
            }
        }
        Ok(())
    }
}

fn normalize_header_list(names: &mut [String]) -> Result<()> {
    ensure!(
        names.len() <= 24,
        WebProxyError("每个方向最多移除 24 个 HTTP 头")
    );
    // 复用现有响应头校验，两个方向均禁止删除 Host、连接控制及来源保留头。
    let rules: Vec<_> = names
        .iter()
        .map(|name| Rule {
            name: name.clone(),
            source: Source::Fixed,
            value: String::new(),
        })
        .collect();
    http_headers::validate(&rules, Destination::ProxyResponse).context(WebProxyError(
        "移除的 HTTP 头须为有效且不重复的非保留字段名，最长 64 字节",
    ))?;
    for name in names {
        name.make_ascii_lowercase();
    }
    Ok(())
}
