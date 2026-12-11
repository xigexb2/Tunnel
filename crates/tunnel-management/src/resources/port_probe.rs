//! 端口池按监听配置实测 TCP 和 UDP，保留服务端自身占用信息。

use serde::Serialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use tokio::sync::Mutex;
use tunnel_gateway::{ListenerProbe, NativeIngress, PublicEndpoints};
use tunnel_protocol::Kind;
use tunnel_storage::{PortPoolEntry, PublicKind};

mod monitor;
pub(super) use monitor::INTERVAL_SECONDS;
pub use monitor::PortPoolProbe;

// 实际绑定互斥，调用方先取得映射读锁，避免并发探测相互误判。
pub(crate) static PROBE_GATE: Mutex<()> = Mutex::const_new(());

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Usage {
    Available,
    Used,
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
            "available" | "free" => self.usage == Usage::Available,
            "used" => self.usage == Usage::Used,
            "occupied" => self.usage == Usage::Occupied,
            "tcp" => self.tcp_usage == Usage::Used,
            "udp" => self.udp_usage == Some(Usage::Used),
            _ => true,
        }
    }
}

pub(super) struct Probe {
    sockets: ListenerProbe,
    native_ip: IpAddr,
    native_ports: HashMap<u16, (bool, bool)>,
    web_ip: IpAddr,
    web_ports: HashMap<u16, (Option<PublicKind>, bool)>,
    socket_ports: [(Option<SocketAddr>, bool); 2],
}

/// 将当前兼容入口的租约合并到端口资源的占用标志。
pub(super) fn merge_compat_usage(
    entries: &mut [PortPoolEntry],
    compat: &HashMap<u16, (bool, bool)>,
) {
    for entry in entries {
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
            .await
            .unwrap_or_else(|| (Ipv4Addr::UNSPECIFIED.into(), HashMap::new()));
        Self {
            sockets: ListenerProbe::default(),
            native_ip: native.config().map_or(web_ip, |config| config.ip),
            native_ports,
            web_ip,
            web_ports,
            socket_ports: [PublicKind::Ws, PublicKind::Wss]
                .map(|kind| (endpoints.socket_endpoint(kind), endpoints.listens(kind))),
        }
    }

    pub(super) fn check(&self, entry: PortPoolEntry) -> io::Result<CheckedEntry> {
        let port = entry.port;
        let mut dedicated = self
            .socket_ports
            .iter()
            .filter_map(|(address, running)| {
                address
                    .filter(|addr| addr.port() == port)
                    .map(|addr| (addr, *running))
            })
            .peekable();
        let (tcp_usage, udp_usage) = if dedicated.peek().is_some() {
            let mut statuses = Vec::with_capacity(2);
            for (address, running) in dedicated {
                statuses.push(check_protocol(
                    &self.sockets,
                    Kind::Tcp,
                    [address],
                    running,
                    entry.tcp_allocated,
                )?);
            }
            (summarize(statuses), None)
        } else {
            let (native_tcp, native_udp) =
                self.native_ports.get(&port).copied().unwrap_or_default();
            let (web_tcp, web_udp) = self.web_ports.get(&port).copied().unwrap_or_default();
            let addresses = [self.native_ip, self.web_ip];
            let addresses = addresses.iter().enumerate().filter_map(|(index, ip)| {
                (index == 0 || self.native_ip != self.web_ip).then_some(SocketAddr::new(*ip, port))
            });
            (
                check_protocol(
                    &self.sockets,
                    Kind::Tcp,
                    addresses.clone(),
                    native_tcp || web_tcp.is_some(),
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
    ) -> io::Result<Vec<CheckedEntry>> {
        let mut checked = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            if index != 0 && index % 128 == 0 {
                tokio::task::yield_now().await;
            }
            checked.push(self.check(entry)?);
        }
        Ok(checked)
    }
}

fn summarize(statuses: impl IntoIterator<Item = Usage>) -> Usage {
    let mut summary = Usage::Available;
    for status in statuses {
        match status {
            Usage::Occupied => return Usage::Occupied,
            Usage::Used => summary = Usage::Used,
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
    if running {
        return Ok(Usage::Used);
    }
    for address in addresses {
        if !bind_available(sockets, kind, address)? {
            return Ok(Usage::Occupied);
        }
    }
    Ok(if allocated {
        Usage::Used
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
