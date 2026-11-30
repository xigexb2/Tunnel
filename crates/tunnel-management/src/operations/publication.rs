//! 网络部署声明用于判断原生监听端口的发布状态。

use anyhow::{Result, bail, ensure};
use std::{env, ops::RangeInclusive, sync::Arc};
use tunnel_gateway::NativeIngress;
use tunnel_storage::Mapping;

const VARIABLE: &str = "XIGEXB_PORT_PUBLICATION";
const MAX_CONFIGURATION_BYTES: usize = 4096;
const MAX_RANGES: usize = 128;

#[derive(Clone, Default)]
pub struct PortPublication(Arc<Mode>);

#[derive(Default)]
enum Mode {
    #[default]
    Unknown,
    Host,
    Bridge {
        tcp: Vec<RangeInclusive<u16>>,
        udp: Vec<RangeInclusive<u16>>,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum PublicationState {
    NotApplicable,
    Unknown,
    HostNetwork,
    LoopbackOnly,
    BridgePublished,
    BridgeUnpublished,
}

impl PublicationState {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "publication_unknown",
            Self::HostNetwork => "host_network",
            Self::LoopbackOnly => "loopback_only",
            Self::BridgePublished => "bridge_published",
            Self::BridgeUnpublished => "bridge_unpublished",
        }
    }

    pub(super) fn source(self) -> &'static str {
        match self {
            Self::NotApplicable | Self::Unknown | Self::LoopbackOnly => "configuration",
            Self::HostNetwork | Self::BridgePublished | Self::BridgeUnpublished => {
                "deployment_declaration"
            }
        }
    }
}

impl PortPublication {
    /// 读取部署侧声明。省略变量时保留未知状态。
    pub fn from_env() -> Result<Self> {
        match env::var(VARIABLE) {
            Ok(value) => Ok(Self(Arc::new(parse(&value)?))),
            Err(env::VarError::NotPresent) => Ok(Self::default()),
            Err(env::VarError::NotUnicode(_)) => bail!("{VARIABLE} 必须是 UTF-8 文本"),
        }
    }

    pub(super) fn status(&self, mapping: &Mapping, native: &NativeIngress) -> PublicationState {
        let Some(port) = mapping.port else {
            return PublicationState::NotApplicable;
        };
        if native
            .config()
            .is_some_and(|config| config.ip.is_loopback())
        {
            return PublicationState::LoopbackOnly;
        }
        match self.0.as_ref() {
            Mode::Unknown => PublicationState::Unknown,
            Mode::Host => PublicationState::HostNetwork,
            Mode::Bridge { tcp, udp } => {
                let ranges = if mapping.kind == "udp" { udp } else { tcp };
                if ranges.iter().any(|range| range.contains(&port)) {
                    PublicationState::BridgePublished
                } else {
                    PublicationState::BridgeUnpublished
                }
            }
        }
    }
}

fn parse(value: &str) -> Result<Mode> {
    ensure!(
        value.len() <= MAX_CONFIGURATION_BYTES,
        "{VARIABLE} 发布声明过长"
    );
    let mut entries = value.split(',').map(str::trim);
    match entries.next() {
        Some("host") if entries.next().is_none() => return Ok(Mode::Host),
        Some("bridge") => (),
        _ => bail!("{VARIABLE} 需要 host 或 bridge 模式"),
    }
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for (index, entry) in entries.enumerate() {
        ensure!(index < MAX_RANGES, "{VARIABLE} 发布端口范围过多");
        let Some((protocol, ports)) = entry.split_once(':') else {
            bail!("{VARIABLE} 端口项需要 tcp 或 udp 协议前缀");
        };
        let ranges = match protocol {
            "tcp" => &mut tcp,
            "udp" => &mut udp,
            _ => bail!("{VARIABLE} 仅支持 tcp 和 udp"),
        };
        let (start, end) = ports.split_once('-').unwrap_or((ports, ports));
        let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
            bail!("{VARIABLE} 端口必须在 1 到 65535 之间");
        };
        ensure!(start > 0 && start <= end, "{VARIABLE} 端口范围无效");
        ranges.push(start..=end);
    }
    Ok(Mode::Bridge { tcp, udp })
}
