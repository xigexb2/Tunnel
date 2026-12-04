//! XTCP 租约的签名编码和用途绑定。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const HEADER: &str = "x-xigexb-p2p-signed-lease";
pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Visitor,
    Provider,
}

impl Audience {
    pub fn index(self) -> usize {
        match self {
            Self::Visitor => 0,
            Self::Provider => 1,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub device: String,
    pub control_certificate: String,
    pub control_epoch: Uuid,
    pub direct_certificate: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub issuer: String,
    pub access_id: Uuid,
    pub owner: String,
    pub path: String,
    pub revision: i64,
    /// 固定顺序为访问端、提供端。
    pub peers: [Endpoint; 2],
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub scope: Scope,
    pub audience: Audience,
    #[serde(with = "crate::binary::byte_vec")]
    pub key: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub sequence: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(with = "crate::binary::byte_vec")]
    pub signature: Vec<u8>,
}

impl Scope {
    /// 使用域分隔、固定字段顺序和显式长度，避免跨用途或 JSON 表示差异。
    pub fn signing_bytes(&self, audience: Audience, lease: &Lease) -> Vec<u8> {
        let mut bytes = b"xigexb-p2p/signed-lease/v2/mldsa65\0".to_vec();
        bytes.extend_from_slice(self.access_id.as_bytes());
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.push(audience.index() as u8);
        for value in [&self.issuer, &self.owner, &self.path] {
            text(&mut bytes, value);
        }
        for peer in &self.peers {
            bytes.extend_from_slice(peer.control_epoch.as_bytes());
            for value in [
                &peer.device,
                &peer.control_certificate,
                &peer.direct_certificate,
            ] {
                text(&mut bytes, value);
            }
        }
        bytes.extend_from_slice(&lease.sequence.to_be_bytes());
        bytes.extend_from_slice(&lease.issued_at.to_be_bytes());
        bytes.extend_from_slice(&lease.expires_at.to_be_bytes());
        bytes
    }
}

fn text(bytes: &mut Vec<u8>, value: &str) {
    bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
    bytes.extend_from_slice(value.as_bytes());
}
