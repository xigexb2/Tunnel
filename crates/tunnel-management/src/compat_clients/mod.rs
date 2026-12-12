//! 管理第三方兼容客户端的监听与认证设置

mod certificates;
mod frp;
mod frp_certificate_routes;
pub(crate) mod jks;
mod neutrino;
pub(crate) mod routes;
mod store;

use anyhow::{Result, ensure};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

pub use frp::{FrpOptions, FrpSettings, FrpWireProtocol};
pub use neutrino::{NeutrinoCredential, NeutrinoMapping, NeutrinoProtocol, NeutrinoSettings};
pub(super) use routes::router;
pub use store::{CompatClients, reset_credentials};

const MAX_CERTIFICATE_PEM_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum Protocol {
    Frp,
    Neutrino,
}

impl Protocol {
    fn runtime_index(self) -> usize {
        match self {
            Self::Frp => 0,
            Self::Neutrino => 1,
        }
    }

    fn resource(self) -> &'static str {
        match self {
            Self::Frp => "frp",
            Self::Neutrino => "neutrino",
        }
    }
}

#[derive(Default)]
enum SecretUpdate<T> {
    #[default]
    Keep,
    Replace(Option<T>),
}

impl<T> SecretUpdate<T> {
    fn apply(self, stored: Option<T>) -> Option<T> {
        match self {
            Self::Keep => stored,
            Self::Replace(value) => value,
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for SecretUpdate<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Option::<T>::deserialize(input).map(Self::Replace)
    }
}

fn validate_material(value: &Option<Zeroizing<String>>, limit: usize, message: &str) -> Result<()> {
    ensure!(
        value.as_ref().is_none_or(|value| {
            !value.trim().is_empty() && value.len() <= limit && !value.contains('\0')
        }),
        "{message}"
    );
    Ok(())
}

fn normalize_certificate(value: &mut Option<Zeroizing<String>>) -> Result<()> {
    if let Some(pem) = value {
        let normalized = tunnel_pki::public_certificate_pem(pem)?;
        // 按 PEM 规范折行后大小可能增加，写入前仍须满足读取和后续保存的上限
        ensure!(
            normalized.len() <= MAX_CERTIFICATE_PEM_BYTES,
            "规范化后的 TLS 证书 PEM 超过 64 KiB"
        );
        *pem = Zeroizing::new(normalized);
    }
    Ok(())
}

/// 旧设置未标注 TCP 接入模式，按当时配置保留独立监听。
fn legacy_tcp_listener() -> bool {
    true
}
