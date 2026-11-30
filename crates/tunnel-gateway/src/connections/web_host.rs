//! 授权共端口仅接受明确配置的设备 Host

use anyhow::{Context, Result, ensure};
use std::sync::Arc;
use tokio_tungstenite::tungstenite::http::{HeaderMap, Uri, header::HOST, uri::Authority};

#[derive(Clone, Debug)]
pub struct WebHost(Arc<str>);

impl WebHost {
    pub fn parse(value: &str) -> Result<Self> {
        let authority: Authority = value.parse().context("设备 Web 入口 Host 无效")?;
        let host = authority.host().trim_end_matches('.');
        ensure!(
            !value.contains('@') && value == authority.host() && !host.is_empty(),
            "设备 Web 入口 Host 仅填写不带端口的域名或 IP"
        );
        Ok(Self(Arc::from(host.to_ascii_lowercase())))
    }

    pub(crate) fn accepts(&self, uri: &Uri, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(HOST).iter();
        let header = values.next();
        let authority = uri.authority();
        values.next().is_none()
            && (header.is_some() || authority.is_some())
            && header.is_none_or(|value| {
                value
                    .to_str()
                    .ok()
                    .and_then(|value| value.parse::<Authority>().ok())
                    .is_some_and(|authority| self.matches(&authority))
            })
            && authority.is_none_or(|authority| self.matches(authority))
    }

    fn matches(&self, authority: &Authority) -> bool {
        !authority.as_str().contains('@')
            && authority
                .host()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&self.0)
    }
}
