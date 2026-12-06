//! XTCP 租约的签名编码和用途绑定。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const HEADER: &str = "x-xigexb-p2p-signed-lease";
pub const PUBLIC_KEY_BYTES: usize = 2592;
pub const SIGNATURE_BYTES: usize = 4627;

/// 租约的预期接收方，角色参与签名且对应固定端点位置
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Visitor,
    Provider,
}

impl Audience {
    /// 返回端点在签名载荷中的固定顺序
    pub fn index(self) -> usize {
        match self {
            Self::Visitor => 0,
            Self::Provider => 1,
        }
    }
}

/// 将设备、当前控制会话和本次直连身份绑定为一个租约端点
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub device: String,
    pub control_certificate: String,
    pub control_epoch: Uuid,
    pub direct_certificate: String,
}

/// 签名的业务范围，包括签发者、映射版本和双方证书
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

/// 由网关通过已认证信令发布的签名验证公钥及其作用范围
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub scope: Scope,
    pub audience: Audience,
    #[serde(with = "crate::binary::byte_vec")]
    pub key: Vec<u8>,
}

/// 带序号和 Unix 秒有效窗口的租约，顺序、防重放与签名由接收端校验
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
        let mut bytes = b"xigexb-p2p/signed-lease/v2/mldsa87\0".to_vec();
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
