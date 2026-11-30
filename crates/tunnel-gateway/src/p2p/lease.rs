//! 网关签发独立的 XTCP 授权租约。

use super::signal::ControlIdentity;
use anyhow::{Context, Result, anyhow, ensure};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use tunnel_protocol::{
    Response,
    p2p::{
        LEASE_SECONDS,
        lease::{Audience, Endpoint, Lease, Offer, Scope},
    },
};
use uuid::Uuid;

pub(super) struct Authority(Ed25519KeyPair);

pub(super) struct PendingScope<'a, 'scope> {
    pub(super) signer: &'a Authority,
    pub(super) owner: &'scope str,
    pub(super) path: &'scope str,
    pub(super) revision: i64,
    pub(super) peers: &'scope [ControlIdentity; 2],
}

impl<'a> PendingScope<'a, '_> {
    pub(super) fn bind(self, access_id: Uuid, certificates: [String; 2]) -> Session<'a> {
        self.signer.session(
            access_id,
            (self.owner, self.path, self.revision),
            self.peers,
            certificates,
        )
    }
}

impl Authority {
    pub(super) fn new() -> Result<Self> {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| anyhow!("无法生成 XTCP 租约签名密钥"))?;
        Ok(Self(
            Ed25519KeyPair::from_pkcs8(key.as_ref())
                .map_err(|_| anyhow!("无法加载 XTCP 租约签名密钥"))?,
        ))
    }

    pub(super) fn session<'a>(
        &'a self,
        access_id: Uuid,
        (owner, path, revision): (&str, &str, i64),
        peers: &[ControlIdentity; 2],
        certificates: [String; 2],
    ) -> Session<'a> {
        let [visitor, provider] = certificates;
        let bind = |index: usize, direct_certificate| {
            let peer = &peers[index];
            Endpoint {
                device: peer.device.clone(),
                control_certificate: peer.certificate.clone(),
                control_epoch: peer.generation,
                direct_certificate,
            }
        };
        Session {
            authority: self,
            scope: Scope {
                issuer: tunnel_pki::fingerprint(self.0.public_key().as_ref()),
                access_id,
                owner: owner.to_owned(),
                path: path.to_owned(),
                revision,
                peers: [bind(0, visitor), bind(1, provider)],
            },
            sequence: 0,
        }
    }
}

pub(super) struct Session<'a> {
    authority: &'a Authority,
    scope: Scope,
    sequence: u64,
}

impl Session<'_> {
    pub(super) fn revision(&self) -> i64 {
        self.scope.revision
    }

    pub(super) fn offer(&self, audience: Audience) -> Offer {
        Offer {
            scope: self.scope.clone(),
            audience,
            key: self.authority.0.public_key().as_ref().to_vec(),
        }
    }

    /// 固定按访问端、提供端返回，两份租约使用同一序号和绝对截止。
    pub(super) fn renew(&mut self, expires_at: i64) -> Result<[Response; 2]> {
        let issued_at = tunnel_pki::now();
        ensure!(
            (1..=LEASE_SECONDS).contains(&expires_at.saturating_sub(issued_at)),
            "XTCP 续租截止超出允许范围"
        );
        self.sequence = self.sequence.checked_add(1).context("XTCP 租约序号耗尽")?;
        Ok([Audience::Visitor, Audience::Provider].map(|role| {
            let mut lease = Lease {
                sequence: self.sequence,
                issued_at,
                expires_at,
                signature: Vec::new(),
            };
            let binding = self.offer(role);
            lease.signature = self
                .authority
                .0
                .sign(&binding.signing_bytes(&lease))
                .as_ref()
                .to_vec();
            Response::P2pSignedLease { lease }
        }))
    }
}
