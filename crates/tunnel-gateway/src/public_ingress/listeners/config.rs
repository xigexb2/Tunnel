//! 公网监听地址与协议对应关系。

use super::{PublicEndpoints, https};
use anyhow::{Result, ensure};
use std::net::SocketAddr;
use tunnel_storage::PublicKind;

#[derive(Clone, Default)]
pub struct PublicListenerConfig {
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub tcpmux: Option<SocketAddr>,
    pub termination: Option<(SocketAddr, Option<https::identity::PublicIdentitySource>)>,
    pub http3: Option<(SocketAddr, https::identity::PublicIdentitySource)>,
}

impl PublicListenerConfig {
    pub(super) fn certificate_source(
        &self,
    ) -> Result<Option<https::identity::PublicIdentitySource>> {
        let https = self
            .termination
            .as_ref()
            .and_then(|(_, source)| source.as_ref());
        let http3 = self.http3.as_ref().map(|(_, source)| source);
        ensure!(
            https.zip(http3).is_none_or(|(left, right)| left == right),
            "HTTPS 与 HTTP/3 必须使用同一公网证书源"
        );
        Ok(https.or(http3).cloned())
    }

    pub(super) fn endpoints(&self) -> PublicEndpoints {
        PublicEndpoints {
            http: self.http,
            https: self.https,
            tcpmux: self.tcpmux,
            https_terminate: self.termination.as_ref().map(|(address, _)| *address),
            https_http3: self.http3.as_ref().map(|(address, _)| *address),
            ..PublicEndpoints::default()
        }
    }

    pub(super) fn configures(&self, kind: PublicKind) -> bool {
        match kind {
            PublicKind::Http => {
                self.http.is_some() || self.termination.is_some() || self.http3.is_some()
            }
            PublicKind::Https => self.https.is_some(),
            PublicKind::Tcpmux => self.tcpmux.is_some(),
            PublicKind::Ws => self.http.is_some(),
            PublicKind::Wss => self.termination.is_some(),
        }
    }

    pub(super) fn for_kind(&self, kind: PublicKind) -> Self {
        match kind {
            PublicKind::Http | PublicKind::Ws | PublicKind::Wss => Self {
                http: self.http,
                termination: self.termination.clone(),
                http3: self.http3.clone(),
                ..Self::default()
            },
            PublicKind::Https => Self {
                https: self.https,
                ..Self::default()
            },
            PublicKind::Tcpmux => Self {
                tcpmux: self.tcpmux,
                ..Self::default()
            },
        }
    }
}
