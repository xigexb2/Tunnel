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
use tunnel_protocol::{Kind, relay_protocol::RelayProtocol};
use tunnel_storage::{Mapping, PublicRoute};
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

/// 生成后端拨号参数。健康检查没有访问端地址，仅检查目标连通性
pub(in crate::public_ingress) fn tcp_mapping(
    route: &PublicRoute,
    (provider, target): (&str, &str),
) -> Mapping {
    Mapping {
        path: route.runtime_path(),
        label: route.config.label.clone(),
        note: String::new(),
        apply_global_security_group: true,
        apply_client_security_group: true,
        kind: Kind::Tcp.name().into(),
        provider: provider.to_owned(),
        port: None,
        business_protocols: Vec::new(),
        first_data_timeout_secs: tunnel_storage::DEFAULT_FIRST_DATA_TIMEOUT_SECS,
        server_speaks_first: false,
        udp_policy: None,
        proxy_protocol: None,
        relay_protocol: route.config.relay_protocol,
        relay_compression: route.config.relay_compression,
        applied_revision: None,
        target: target.to_owned(),
        target_protocol: None,
        target_idle_ms: None,
        target_adapter: None,
        enabled: true,
    }
}
