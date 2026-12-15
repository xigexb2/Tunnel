//! 服务端直连和客户端中继共用公网路由授权、带宽与计量。

use crate::{
    direct::{Backend, direct_bridge},
    relay::{FlowMetrics, lifetime},
};
use anyhow::Result;
use tokio::{
    io::{DuplexStream, split},
    net::TcpStream,
    time::sleep,
};
use tunnel_protocol::relay_protocol::RelayProtocol;
use tunnel_transport::{self as wire, bandwidth::ConnectionBandwidth};

impl Backend<TcpStream> {
    /// 独立监听撤权和链路关闭，即使后端读写或限速正在等待也能及时回收。
    pub(super) async fn bridge(
        self,
        stream: DuplexStream,
        metrics: FlowMetrics<'_>,
        bandwidth: ConnectionBandwidth<'_>,
        stop: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        match self {
            Self::Direct(remote) => tokio::select! {
                biased;
                _ = stop => Ok(()),
                result = direct_bridge(stream, remote, metrics, bandwidth, None) => result,
            },
            Self::Relay(bound) => {
                let bound = *bound;
                let (read, write) = split(stream);
                wire::stream_bridge_limited(
                    bound.socket,
                    read,
                    write,
                    bandwidth,
                    |len| metrics.record(len, false, true),
                    |len| metrics.record(len, false, false),
                    async {
                        tokio::select! {
                            _ = stop => {}
                            _ = bound.device_use.cancelled() => {}
                            _ = sleep(lifetime(bound.expires)) => {}
                        }
                        bound.protocol == RelayProtocol::Kcp
                    },
                )
                .await
            }
        }
    }
}
