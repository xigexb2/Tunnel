//! 仅在显式启用时读取代理环境，并按原始入口地址匹配直连范围

mod no_proxy;

use super::UpstreamProxy;
use anyhow::{Context, Result, ensure};
use no_proxy::NoProxy;
use std::{env, sync::Arc};
use tokio_tungstenite::tungstenite::http::Uri;

const PROXY_KEYS: [&str; 5] = [
    "https_proxy",
    "HTTPS_PROXY",
    "http_proxy",
    "all_proxy",
    "ALL_PROXY",
];
const BYPASS_KEYS: [&str; 2] = ["no_proxy", "NO_PROXY"];

#[derive(Clone, Default)]
pub(super) struct ProxyPolicy(Option<Arc<Route>>);

struct Route {
    proxy: UpstreamProxy,
    bypass: NoProxy,
}

impl ProxyPolicy {
    /// 固定应用代理变量优先级。显式代理独立于环境直连列表。
    pub fn read(explicit: Option<&UpstreamProxy>, from_environment: bool) -> Result<Self> {
        if let Some(proxy) = explicit {
            return Ok(Self(Some(Arc::new(Route {
                proxy: proxy.clone(),
                bypass: NoProxy::default(),
            }))));
        }
        if !from_environment {
            return Ok(Self::default());
        }

        let mut proxies = [const { None }; PROXY_KEYS.len()];
        let mut bypasses = [const { None }; BYPASS_KEYS.len()];
        // 在 Windows 上也按环境键的实际拼写匹配，避免误读大写 HTTP_PROXY。
        for (key, value) in env::vars_os() {
            if let Some(index) = PROXY_KEYS.iter().position(|candidate| key == *candidate) {
                proxies[index] = Some(value);
            } else if let Some(index) = BYPASS_KEYS.iter().position(|candidate| key == *candidate) {
                bypasses[index] = Some(value);
            }
        }
        let Some((key, value)) = PROXY_KEYS
            .into_iter()
            .zip(proxies)
            .find_map(|(key, value)| {
                value
                    .filter(|entry| !entry.is_empty())
                    .map(|value| (key, value))
            })
        else {
            return Ok(Self::default());
        };
        let proxy = value
            .to_str()
            .with_context(|| format!("环境变量 {key} 必须使用 UTF-8"))?
            .parse()
            .with_context(|| format!("环境变量 {key} 配置无效"))?;
        let bypass = match BYPASS_KEYS
            .into_iter()
            .zip(bypasses)
            .find_map(|(key, value)| value.map(|value| (key, value)))
        {
            Some((key, value)) => NoProxy::parse(
                value
                    .to_str()
                    .with_context(|| format!("环境变量 {key} 必须使用 UTF-8"))?,
            )
            .with_context(|| format!("环境变量 {key} 配置无效"))?,
            None => NoProxy::default(),
        };
        Ok(Self(Some(Arc::new(Route { proxy, bypass }))))
    }

    pub fn is_configured(&self) -> bool {
        self.0.is_some()
    }

    pub fn select(&self, host: &str, port: u16) -> Option<&UpstreamProxy> {
        let route = self.0.as_deref()?;
        (!route.bypass.matches(host, port)).then_some(&route.proxy)
    }

    /// UDP 中继只可直连，不在代理失败后自动切换传输。
    pub fn validate_relay(&self, endpoint: &str) -> Result<()> {
        if !self.is_configured() {
            return Ok(());
        }
        let uri: Uri = endpoint.parse().context("无效中继地址")?;
        if matches!(uri.scheme_str(), Some("wss" | "tls" | "ws")) {
            return Ok(());
        }
        let host = uri.host().context("中继缺少主机")?.trim_matches(['[', ']']);
        let port = uri.port_u16().context("中继缺少端口")?;
        ensure!(
            self.select(host, port).is_none(),
            "上行代理要求基于 TCP 的工作中继，不能代理 QUIC 或 KCP"
        );
        Ok(())
    }
}
