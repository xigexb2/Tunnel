//! 服务器直接连接业务目标。拨号不经过设备控制通道，转发复用入口的限速和计量。

use crate::relay::{Activity, FlowMetrics, FlowQuota};
use anyhow::{Context, Result};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    net::{TcpStream, UdpSocket, lookup_host},
    time::timeout,
};
use tunnel_protocol::{IO_TIMEOUT_SECS, Kind, frame::MAX_TCP, proxy_protocol};
use tunnel_session::{Bound, RelayProtocol};
use tunnel_transport::bandwidth::{ConnectionBandwidth, ConnectionBucket};

/// 设备中继保留真实控制代次，服务端套接字不创建虚拟客户端和工作票据。
pub(crate) enum Backend<S> {
    Relay(Box<Bound>),
    Direct(S),
}

impl<S> Backend<S> {
    pub(crate) fn transport(&self) -> Option<RelayProtocol> {
        match self {
            Self::Relay(bound) => Some(bound.protocol),
            Self::Direct(_) => None,
        }
    }

    pub(crate) fn generation(&self) -> i64 {
        match self {
            Self::Relay(bound) => bound.identity_generation,
            Self::Direct(_) => 0,
        }
    }
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(8);
type Proxy = (proxy_protocol::Version, SocketAddr, SocketAddr);

/// 域名只解析一次，过滤不可用的地址后直接按数值地址拨号。
async fn addresses(endpoint: &str) -> Result<impl Iterator<Item = SocketAddr>> {
    tunnel_protocol::validate_target_endpoint(endpoint)?;
    Ok(lookup_host(endpoint)
        .await?
        .filter(|address| address.is_ipv4() && tunnel_protocol::validate_target(*address).is_ok()))
}

/// 连接固定 TCP 目标，在业务字节前写入可选的 PROXY 头。
pub(crate) async fn direct_tcp(endpoint: &str, proxy: Option<Proxy>) -> Result<TcpStream> {
    timeout(DIAL_TIMEOUT, async {
        let mut error = None;
        for address in addresses(endpoint).await? {
            match TcpStream::connect(address).await {
                Ok(mut socket) => {
                    tunnel_transport::tune_tcp(&socket);
                    if let Some((version, source, destination)) = proxy {
                        let header =
                            proxy_protocol::encode(version, Kind::Tcp, source, destination)?;
                        socket.write_all(header.as_ref()).await?;
                    }
                    return Ok(socket);
                }
                Err(cause) => error = Some(cause),
            }
        }
        Err(error.context("服务器直连目标缺少可用的 IPv4 地址")?.into())
    })
    .await
    .context("服务器直连 TCP 目标超时")?
}

/// 独立 UDP 套接字固定对端，按来源会话或独立请求绑定其生命周期。
pub(crate) async fn direct_udp(endpoint: &str) -> Result<UdpSocket> {
    timeout(DIAL_TIMEOUT, async {
        let target = addresses(endpoint)
            .await?
            .next()
            .context("服务器直连目标缺少可用的 IPv4 地址")?;
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        socket.connect(target).await?;
        Ok(socket)
    })
    .await
    .context("服务器直连 UDP 目标超时")?
}

/// 两个方向独立半关闭，读到 EOF 后仍允许反方向传完响应。
pub(crate) async fn direct_bridge(
    local: impl AsyncRead + AsyncWrite + Unpin,
    remote: impl AsyncRead + AsyncWrite + Unpin,
    metrics: FlowMetrics<'_>,
    bandwidth: ConnectionBandwidth<'_>,
    native: Option<(FlowQuota<'_>, Option<u32>)>,
) -> Result<()> {
    let (client, reply) = split(local);
    let (target, send) = split(remote);
    let (quota, idle_ms) = native.unzip();
    let timer = idle_ms
        .flatten()
        .map(|ms| (Activity::new(), Duration::from_millis(ms.into())));
    let activity = timer.as_ref().map(|(activity, _)| activity);
    let bridge = async {
        tokio::try_join!(
            pump(
                client,
                send,
                metrics,
                bandwidth.ingress,
                quota,
                activity,
                true
            ),
            pump(
                target,
                reply,
                metrics,
                bandwidth.egress,
                quota,
                activity,
                false
            ),
        )?;
        Ok(())
    };
    let Some((activity, window)) = &timer else {
        return bridge.await;
    };
    tokio::select! {
        result = bridge => result,
        _ = activity.idle_after(*window) => Ok(()),
    }
}

async fn pump(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    metrics: FlowMetrics<'_>,
    mut bandwidth: ConnectionBucket<'_>,
    quota: Option<FlowQuota<'_>>,
    activity: Option<&Activity>,
    upload: bool,
) -> Result<()> {
    let mut buffer = vec![0; MAX_TCP];
    let limit = Duration::from_secs(IO_TIMEOUT_SECS);
    loop {
        let len = input.read(&mut buffer).await?;
        if len == 0 {
            timeout(limit, output.shutdown()).await??;
            return Ok(());
        }
        bandwidth.acquire(len as u64).await?;
        if let Some(quota) = quota {
            quota.take(len, upload).await?;
        }
        timeout(limit, output.write_all(&buffer[..len])).await??;
        metrics.record(len, false, upload);
        if let Some(activity) = activity {
            activity.mark();
        }
    }
}
