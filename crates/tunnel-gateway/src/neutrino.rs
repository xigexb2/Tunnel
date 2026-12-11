//! Dromara Neutrino Proxy 2.0.3 客户端接入

#![allow(clippy::module_name_repetitions)]

mod auth;
mod business;
mod connection;
mod wire;

pub use auth::{
    AuthFuture, Authenticator, NeutrinoAuth, NeutrinoCredentials, NeutrinoIdentity,
    StaticAuthenticator,
};
pub use business::{NeutrinoBusiness, NeutrinoMapping, NeutrinoMappings, NeutrinoProtocol};
pub use connection::{
    NeutrinoConnection, NeutrinoConnectionPermit, NeutrinoHandler, NeutrinoReader, NeutrinoRuntime,
    NeutrinoSessionFuture, NeutrinoWriter,
};
pub use wire::{
    DEFAULT_MAX_FRAME_LENGTH, InboundMessage, ProxyMessage, TYPE_AUTH, TYPE_CONNECT,
    TYPE_DISCONNECT, TYPE_ERROR, TYPE_HEARTBEAT, TYPE_TRANSFER, TYPE_UDP_CONNECT,
    TYPE_UDP_DISCONNECT, TYPE_UDP_TRANSFER, UdpBaseInfo, read_message, write_message,
};

use anyhow::{Context, Result, ensure};
use std::net::SocketAddr;
use tokio::net::TcpListener;

pub const DEFAULT_PLAIN_LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9655);
pub const DEFAULT_TLS_LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9656);

/// Neutrino 入口配置。TLS 入口由调用方在此监听器上叠加服务端 TLS。
#[derive(Clone, Debug)]
pub struct NeutrinoConfig {
    pub enabled: bool,
    pub plain_listen: Option<SocketAddr>,
    pub tls_listen: Option<SocketAddr>,
    pub max_frame_length: usize,
}

impl Default for NeutrinoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            plain_listen: Some(DEFAULT_PLAIN_LISTEN),
            tls_listen: Some(DEFAULT_TLS_LISTEN),
            max_frame_length: DEFAULT_MAX_FRAME_LENGTH,
        }
    }
}

impl NeutrinoConfig {
    pub fn validate(&self) -> Result<()> {
        wire::validate_frame_limit(self.max_frame_length)?;
        for address in [self.plain_listen, self.tls_listen].into_iter().flatten() {
            ensure!(address.port() != 0, "中微子监听端口不能为 0");
        }
        if let (Some(plain), Some(tls)) = (self.plain_listen, self.tls_listen) {
            ensure!(plain != tls, "中微子明文和 TLS 入口不能共用同一地址");
        }
        Ok(())
    }
}

/// 已绑定的中微子明文和 TLS TCP 监听器。
pub struct NeutrinoListeners {
    pub plain: Option<TcpListener>,
    pub tls: Option<TcpListener>,
}

impl NeutrinoListeners {
    pub async fn bind(config: &NeutrinoConfig) -> Result<Self> {
        config.validate()?;
        if !config.enabled {
            return Ok(Self {
                plain: None,
                tls: None,
            });
        }
        let plain = match config.plain_listen {
            Some(address) => Some(
                TcpListener::bind(address)
                    .await
                    .context("绑定中微子明文入口")?,
            ),
            None => None,
        };
        let tls = match config.tls_listen {
            Some(address) => match TcpListener::bind(address).await {
                Ok(listener) => Some(listener),
                Err(error) => {
                    drop(plain);
                    return Err(error).context("绑定中微子 TLS 入口");
                }
            },
            None => None,
        };
        Ok(Self { plain, tls })
    }
}
