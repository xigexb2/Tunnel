//! 端口池按监听配置实测 TCP 和 UDP，保留服务端自身占用信息。

use serde::Serialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use tokio::sync::Mutex;
use tunnel_gateway::{ListenerProbe, NativeIngress, PublicEndpoints};
use tunnel_protocol::{
    Kind,
    endpoint_port_status::{Protocol as RemoteProtocol, Usage as RemoteUsage},
};
use tunnel_storage::{PortPoolEntry, PublicKind};

mod monitor;
pub(super) use monitor::INTERVAL_SECONDS;
pub use monitor::PortPoolProbe;

// 实际绑定互斥，调用方先取得映射读锁，避免并发探测相互误判。
pub(crate) static PROBE_GATE: Mutex<()> = Mutex::const_new(());

/// 端口探测状态，按实际监听与业务分配划分为互斥的四态。
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Usage {
    /// 未分配且当前可以绑定。
    Available,
    /// 已分配给穿透业务，但尚未由 Tunnel 监听。
    Allocated,
    /// 已由 Tunnel 自身监听使用。
    Used,
    /// 当前不可绑定，且不是 Tunnel 自身监听。
    Occupied,
}

#[derive(Serialize)]
pub(super) struct CheckedEntry {
    #[serde(flatten)]
    entry: PortPoolEntry,
    usage: Usage,
    tcp_usage: Usage,
    udp_usage: Option<Usage>,
}

impl CheckedEntry {
    pub(super) fn matches(&self, usage: &str) -> bool {
        match usage {
            // free/tcp/udp 是持久化分配筛选，必须与数据库查询保持一致。
            "free" => !self.entry.tcp_allocated && !self.entry.udp_allocated,
            "tcp" => self.entry.tcp_allocated,
            "udp" => self.entry.udp_allocated,
            "available" => self.usage == Usage::Available,
            "allocated" => self.usage == Usage::Allocated,
            "used" => self.usage == Usage::Used,
            "occupied" => self.usage == Usage::Occupied,
            _ => true,
        }
    }
}

pub(super) struct Probe {
    sockets: ListenerProbe,
    native_ip: IpAddr,
    native_ports: HashMap<u16, (bool, bool)>,
    web_ip: IpAddr,
    web_ports: HashMap<u16, (Vec<PublicKind>, bool)>,
}

/// 将当前兼容入口的租约合并到端口资源的占用标志。
pub(super) fn merge_compat_usage(
    entries: &mut [PortPoolEntry],
    compat: &HashMap<u16, (bool, bool)>,
) {
    for entry in entries {
        if entry.endpoint_id.is_some() {
            continue;
        }
        if let Some(&(tcp, udp)) = compat.get(&entry.port) {
            entry.tcp_allocated |= tcp;
            entry.udp_allocated |= udp;
        }
    }
}

impl Probe {
    pub(super) async fn snapshot(native: &NativeIngress, endpoints: &PublicEndpoints) -> Self {
        let native_ports = native.listening_ports().await;
        let (web_ip, web_ports) = endpoints
            .web_port_snapshot()
            .unwrap_or_else(|| (Ipv4Addr::UNSPECIFIED.into(), HashMap::new()));
        Self {
            sockets: ListenerProbe::default(),
            native_ip: native.config().map_or(web_ip, |config| config.ip),
            native_ports,
            web_ip,
            web_ports,
        }
    }

    pub(super) fn check(&self, entry: PortPoolEntry) -> io::Result<CheckedEntry> {
        self.check_remote(entry, &HashMap::new())
    }

    pub(super) fn check_remote(
        &self,
        entry: PortPoolEntry,
        remote: &HashMap<(String, u16, RemoteProtocol), RemoteUsage>,
    ) -> io::Result<CheckedEntry> {
        if entry.endpoint_id.is_some() {
            let endpoint_ids = if entry.endpoint_ids.is_empty() {
                entry.endpoint_id.as_deref().into_iter().collect::<Vec<_>>()
            } else {
                entry.endpoint_ids.iter().map(String::as_str).collect()
            };
            let tcp_usage = remote_usage(
                remote,
                &endpoint_ids,
                entry.port,
                RemoteProtocol::Tcp,
                entry.tcp_allocated,
            );
            let udp_usage = remote_usage(
                remote,
                &endpoint_ids,
                entry.port,
                RemoteProtocol::Udp,
                entry.udp_allocated,
            );
            return Ok(CheckedEntry {
                entry,
                usage: summarize([tcp_usage, udp_usage]),
                tcp_usage,
                udp_usage: Some(udp_usage),
            });
        }
        let port = entry.port;
        let (tcp_usage, udp_usage) = {
            let (native_tcp, native_udp) =
                self.native_ports.get(&port).copied().unwrap_or_default();
            let (web_tcp, web_udp) = self
                .web_ports
                .get(&port)
                .map(|(kinds, udp)| (!kinds.is_empty(), *udp))
                .unwrap_or_default();
            let addresses = [self.native_ip, self.web_ip];
            let addresses = addresses.iter().enumerate().filter_map(|(index, ip)| {
                (index == 0 || self.native_ip != self.web_ip).then_some(SocketAddr::new(*ip, port))
            });
            (
                check_protocol(
                    &self.sockets,
                    Kind::Tcp,
                    addresses.clone(),
                    native_tcp || web_tcp,
                    entry.tcp_allocated,
                )?,
                Some(check_protocol(
                    &self.sockets,
                    Kind::Udp,
                    addresses,
                    native_udp || web_udp,
                    entry.udp_allocated,
                )?),
            )
        };
        let usage = summarize(std::iter::once(tcp_usage).chain(udp_usage));
        Ok(CheckedEntry {
            entry,
            usage,
            tcp_usage,
            udp_usage,
        })
    }

    pub(super) async fn check_entries(
        self,
        entries: Vec<PortPoolEntry>,
        remote: &HashMap<(String, u16, RemoteProtocol), RemoteUsage>,
    ) -> io::Result<Vec<CheckedEntry>> {
        let mut checked = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            if index != 0 && index % 128 == 0 {
                tokio::task::yield_now().await;
            }
            checked.push(self.check_remote(entry, remote)?);
        }
        Ok(checked)
    }
}

fn remote_usage(
    remote: &HashMap<(String, u16, RemoteProtocol), RemoteUsage>,
    endpoint_ids: &[&str],
    port: u16,
    protocol: RemoteProtocol,
    allocated: bool,
) -> Usage {
    let mut result = None;
    for endpoint_id in endpoint_ids {
        let Some(value) = remote.get(&((*endpoint_id).to_owned(), port, protocol)) else {
            continue;
        };
        let usage = match value {
            RemoteUsage::Used => Usage::Used,
            RemoteUsage::Occupied => Usage::Occupied,
            RemoteUsage::Allocated => Usage::Allocated,
            RemoteUsage::Available if allocated => Usage::Allocated,
            RemoteUsage::Available => Usage::Available,
        };
        result = Some(match (result, usage) {
            (Some(Usage::Occupied), _) | (_, Usage::Occupied) => Usage::Occupied,
            (Some(Usage::Used), _) | (_, Usage::Used) => Usage::Used,
            (Some(Usage::Allocated), _) | (_, Usage::Allocated) => Usage::Allocated,
            _ => Usage::Available,
        });
    }
    result.unwrap_or(if allocated {
        Usage::Allocated
    } else {
        Usage::Available
    })
}

fn summarize(statuses: impl IntoIterator<Item = Usage>) -> Usage {
    let mut summary = Usage::Available;
    for status in statuses {
        match status {
            Usage::Occupied => return Usage::Occupied,
            Usage::Used => summary = Usage::Used,
            Usage::Allocated if summary == Usage::Available => summary = Usage::Allocated,
            Usage::Allocated => {}
            Usage::Available => {}
        }
    }
    summary
}

fn check_protocol(
    sockets: &ListenerProbe,
    kind: Kind,
    addresses: impl IntoIterator<Item = SocketAddr>,
    running: bool,
    allocated: bool,
) -> io::Result<Usage> {
    // running 只表示 Tunnel 自己的监听快照，优先于任何绑定探测结果。
    if running {
        return Ok(Usage::Used);
    }
    for address in addresses {
        if !bind_available(sockets, kind, address)? {
            return Ok(Usage::Occupied);
        }
    }
    // 探测可绑定时，业务分配与实际监听仍然是两个独立状态。
    Ok(if allocated {
        Usage::Allocated
    } else {
        Usage::Available
    })
}

pub(crate) fn bind_available(
    sockets: &ListenerProbe,
    kind: Kind,
    address: SocketAddr,
) -> io::Result<bool> {
    let probe = match kind {
        Kind::Tcp => sockets.probe_tcp(address),
        Kind::Udp => sockets.probe_udp(address),
    };
    match probe {
        Ok(()) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::AddrInUse
                    | io::ErrorKind::AddrNotAvailable
                    | io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}
