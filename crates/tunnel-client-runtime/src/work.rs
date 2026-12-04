//! 校验工作绑定回执，再连接已授权的业务目标。

use super::{DeviceLogCapture, expect_ready, udp};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use tunnel_protocol::{
    Kind, Response,
    device_logs::Event,
    proxy_protocol,
    relay_protocol::RelayWorkMode,
    target::{TargetProtocol, TargetSettings},
    validate_target_endpoint,
};
use tunnel_transport as wire;

mod adapter;
mod messages;

pub(super) struct Endpoint(String);

impl Endpoint {
    pub(super) fn new(address: SocketAddr, authority: Option<String>) -> Result<Self> {
        let authority = authority.unwrap_or_else(|| address.to_string());
        validate_target_endpoint(&authority)?;
        Ok(Self(authority))
    }

    pub(super) fn authority(&self) -> &str {
        &self.0
    }

    fn host(&self) -> Result<&str> {
        let (host, _) = self.0.rsplit_once(':').context("目标缺少端口")?;
        Ok(host.trim_start_matches('[').trim_end_matches(']'))
    }

    async fn resolve(&self) -> Result<impl Iterator<Item = SocketAddr>> {
        Ok(tokio::net::lookup_host(self.authority())
            .await?
            .filter(|&address| tunnel_protocol::validate_target(address).is_ok())
            .take(16))
    }

    async fn address(&self) -> Result<SocketAddr> {
        if let Ok(address) = self.0.parse::<SocketAddr>() {
            return Ok(address);
        }
        self.resolve().await?.next().context("目标域名没有可用地址")
    }

    async fn connect_tcp(&self) -> Result<TcpStream> {
        let stream = if let Ok(address) = self.0.parse::<SocketAddr>() {
            TcpStream::connect(address).await?
        } else {
            let addresses: Vec<_> = self.resolve().await?.collect();
            ensure!(!addresses.is_empty(), "目标域名没有可用地址");
            TcpStream::connect(addresses.as_slice()).await?
        };
        wire::tune_tcp(&stream);
        Ok(stream)
    }
}

pub(super) struct WorkTarget {
    pub endpoint: Endpoint,
    pub settings: Option<TargetSettings>,
    pub trust: Arc<str>,
    pub source: Option<SocketAddr>,
}

pub(super) async fn work(
    connect: impl std::future::Future<Output = Result<wire::Socket>>,
    binding: tunnel_protocol::snapshot::WorkBinding,
    target: WorkTarget,
    action: RelayWork,
    logs: &DeviceLogCapture,
) -> Result<()> {
    let mut socket = match bind(connect, binding).await {
        Ok(socket) => socket,
        Err(error) => {
            logs.record(Event::WorkRelayFailed);
            return Err(error);
        }
    };
    let kind = match action {
        RelayWork::Tcp(_) => Kind::Tcp,
        RelayWork::Udp { .. } => Kind::Udp,
    };
    if let Some(settings) = target.settings.as_ref() {
        settings.validate(kind)?;
        if !matches!(
            (kind, settings.protocol(kind)),
            (Kind::Tcp, TargetProtocol::Tcp) | (Kind::Udp, TargetProtocol::Udp)
        ) {
            let input = match action {
                RelayWork::Tcp(None) => messages::InputKind::Tcp,
                RelayWork::Udp {
                    session: true,
                    proxy: None,
                } => messages::InputKind::Udp,
                _ => anyhow::bail!("跨协议映射要求无 PROXY 头的 TCP 或会话式 UDP"),
            };
            let result = adapter::forward(
                socket,
                &target.endpoint,
                settings,
                input,
                &target.trust,
                target.source,
            )
            .await;
            if result.is_err() {
                logs.record(Event::WorkTargetUnavailable);
            }
            return result;
        }
    }
    match action {
        RelayWork::Tcp(proxy) => {
            let tcp = match timeout(
                Duration::from_secs(5),
                open_tcp_target(&target.endpoint, proxy),
            )
            .await
            {
                Ok(Ok(tcp)) => tcp,
                _ => {
                    logs.record(Event::WorkTargetUnavailable);
                    return wire::send(
                        &mut socket,
                        &Response::Error {
                            message: "目标连接失败".into(),
                        },
                    )
                    .await;
                }
            };
            wire::send(&mut socket, &Response::Ready).await?;
            wire::tcp_bridge(socket, tcp).await
        }
        RelayWork::Udp { session, proxy } => {
            let address = timeout(Duration::from_secs(5), target.endpoint.address()).await??;
            udp::provide(socket, address, session, proxy).await
        }
    }
}

async fn bind(
    connect: impl std::future::Future<Output = Result<wire::Socket>>,
    binding: tunnel_protocol::snapshot::WorkBinding,
) -> Result<wire::Socket> {
    let mut socket = connect.await?;
    wire::send(&mut socket, &binding.request()).await?;
    if let Some(expected) = binding.revision {
        let reply: Response = wire::receive(&mut socket).await?;
        ensure!(
            matches!(reply, Response::ChannelBound { ticket, revision }
                if ticket == binding.ticket && revision == expected),
            "工作连接的绑定确认与票据版本不符"
        );
        tracing::debug!(revision = expected.revision, "已绑定工作连接的配置版本");
    } else {
        expect_ready(&mut socket).await?;
    }
    Ok(socket)
}

async fn open_tcp_target(target: &Endpoint, proxy: Option<ProxyTcp>) -> Result<TcpStream> {
    let header = proxy
        .map(|metadata| {
            proxy_protocol::encode(
                metadata.version,
                Kind::Tcp,
                metadata.source,
                metadata.destination,
            )
        })
        .transpose()?;
    let mut tcp = target.connect_tcp().await?;
    if let Some(header) = header {
        // 先完整写入协议头，随后才通知网关开始转发业务数据。
        tcp.write_all(header.as_ref()).await?;
    }
    Ok(tcp)
}

pub(super) enum RelayWork {
    Tcp(Option<ProxyTcp>),
    Udp {
        session: bool,
        proxy: Option<(SocketAddr, SocketAddr)>,
    },
}

impl From<RelayWorkMode> for RelayWork {
    fn from(mode: RelayWorkMode) -> Self {
        match mode {
            RelayWorkMode::Tcp => Self::Tcp(None),
            RelayWorkMode::Udp => Self::Udp {
                session: false,
                proxy: None,
            },
            RelayWorkMode::Datagrams => Self::Udp {
                session: true,
                proxy: None,
            },
            RelayWorkMode::ProxyTcp {
                version,
                source,
                destination,
            } => Self::Tcp(Some(ProxyTcp {
                version,
                source,
                destination,
            })),
            RelayWorkMode::ProxyUdp {
                source,
                destination,
            } => Self::Udp {
                session: true,
                proxy: Some((source, destination)),
            },
        }
    }
}

pub(super) struct ProxyTcp {
    pub(super) version: proxy_protocol::Version,
    pub(super) source: SocketAddr,
    pub(super) destination: SocketAddr,
}
