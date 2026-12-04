//! 公网监听地址与协议对应关系。

use super::{PublicEndpoints, https};
use std::net::SocketAddr;
use tunnel_storage::PublicKind;

#[derive(Clone, Default)]
pub struct PublicListenerConfig {
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub tcpmux: Option<SocketAddr>,
    pub termination: Option<SocketAddr>,
    pub http3: Option<SocketAddr>,
    pub identity: Option<https::identity::PublicIdentitySource>,
}

impl PublicListenerConfig {
    pub(super) fn endpoints(&self) -> PublicEndpoints {
        PublicEndpoints {
            http: self.http,
            https: self.https,
            tcpmux: self.tcpmux,
            https_terminate: self.termination,
            https_http3: self.http3,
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
                termination: self.termination,
                http3: self.http3,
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
