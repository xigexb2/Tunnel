//! 网关签发独立的 XTCP 授权租约。

use super::signal::ControlIdentity;
use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use tunnel_protocol::{
    Response,
    p2p::{
        LEASE_SECONDS,
        lease::{Audience, Endpoint, Lease, Offer, SIGNATURE_BYTES, Scope},
    },
};
use uuid::Uuid;

pub(super) struct Authority(PqdsaKeyPair);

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
        Ok(Self(
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
                .map_err(|_| anyhow!("无法生成 XTCP 租约签名密钥"))?,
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
        let sequence = self.sequence.checked_add(1).context("XTCP 租约序号耗尽")?;
        let sign = |role| -> Result<Response> {
            let mut lease = Lease {
                sequence,
                issued_at,
                expires_at,
                signature: vec![0; SIGNATURE_BYTES],
            };
            let content = self.scope.signing_bytes(role, &lease);
            self.authority
                .0
                .sign(&content, &mut lease.signature)
                .map_err(|_| anyhow!("XTCP 租约签名失败"))?;
            Ok(Response::P2pSignedLease { lease })
        };
        let signed = [sign(Audience::Visitor)?, sign(Audience::Provider)?];
        self.sequence = sequence;
        Ok(signed)
    }
}
