//! 初始化独立或与访问者 QUIC 共用端口的 XTCP 探测状态。

use super::{MAX_ACCESSES, P2pIngress, candidates, fallback, lease};
use anyhow::{Context, Result, ensure};
use std::{
    future::pending,
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{net::UdpSocket, sync::Semaphore};

impl P2pIngress {
    pub async fn bind(
        listen: Option<SocketAddr>,
        advertise: Option<SocketAddr>,
    ) -> Result<(Arc<Self>, Option<UdpSocket>)> {
        Self::bind_with_authority(listen, advertise, None).await
    }

    /// 直连叶证书使用当前部署的签发 CA。
    pub async fn bind_managed(
        listen: Option<SocketAddr>,
        advertise: Option<SocketAddr>,
        issuer: Arc<tunnel_pki::Issuer>,
    ) -> Result<(Arc<Self>, Option<UdpSocket>)> {
        Self::bind_with_authority(listen, advertise, listen.is_some().then_some(issuer)).await
    }

    /// 使用访问者 QUIC 的 UDP 监听，探测报文由共用套接字处理。
    pub async fn shared_managed(
        listen: SocketAddr,
        advertise: Option<SocketAddr>,
        issuer: Arc<tunnel_pki::Issuer>,
    ) -> Result<Arc<Self>> {
        ensure!(listen.port() != 0, "共用探测监听需要固定端口");
        let mut ingress = Self::with_local_address(Some(listen), advertise, Some(issuer)).await?;
        ingress.shared_listen = Some(listen);
        Ok(Arc::new(ingress))
    }

    async fn bind_with_authority(
        listen: Option<SocketAddr>,
        advertise: Option<SocketAddr>,
        authority: Option<Arc<tunnel_pki::Issuer>>,
    ) -> Result<(Arc<Self>, Option<UdpSocket>)> {
        let socket = match listen {
            Some(listen) => Some(
                UdpSocket::bind(listen)
                    .await
                    .context("绑定 XTCP 探测入口")?,
            ),
            None => None,
        };
        let local = socket.as_ref().map(UdpSocket::local_addr).transpose()?;
        let ingress = Self::with_local_address(local, advertise, authority).await?;
        Ok((Arc::new(ingress), socket))
    }

    async fn with_local_address(
        local: Option<SocketAddr>,
        advertise: Option<SocketAddr>,
        authority: Option<Arc<tunnel_pki::Issuer>>,
    ) -> Result<Self> {
        ensure!(
            local.is_some() || advertise.is_none(),
            "公布探测地址需要先启用探测监听"
        );
        if let (Some(local), Some(public)) = (local, advertise) {
            ensure!(
                local.is_ipv4() == public.is_ipv4(),
                "探测地址的 IP 族必须与监听一致"
            );
        }
        let endpoint = advertise.or(local);
        if let Some(endpoint) = endpoint {
            ensure!(
                !endpoint.ip().is_unspecified()
                    && !endpoint.ip().is_multicast()
                    && endpoint.port() != 0,
                "XTCP 需公布可访问的 UDP 地址和非零端口"
            );
            tracing::info!(address = %endpoint, "XTCP 探测入口已配置");
        }
        let candidates = if endpoint.is_some() {
            candidates::CandidatePolicy::load().await?
        } else {
            candidates::CandidatePolicy::default()
        };
        Ok(Self {
            endpoint,
            shared_listen: None,
            probes: Arc::default(),
            candidates,
            authority,
            lease_signer: endpoint.map(|_| lease::Authority::new()).transpose()?,
            slots: Semaphore::new(MAX_ACCESSES),
            pending: Mutex::default(),
            attempts: fallback::Attempts::default(),
        })
    }

    pub async fn run(&self, socket: Option<UdpSocket>) -> Result<()> {
        if let Some(socket) = socket {
            self.probes.serve(socket).await?;
        }
        pending().await
    }
}
