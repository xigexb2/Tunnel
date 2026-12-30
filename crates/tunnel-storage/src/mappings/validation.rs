use crate::{DEFAULT_FIRST_DATA_TIMEOUT_SECS, Mapping, mappings::provider};
use anyhow::{Result, ensure};
use tunnel_protocol as protocol;

impl Mapping {
    /// 原生 TCP 入口可识别的业务协议，顺序与管理接口的协议枚举一致。
    pub const TCP_BUSINESS_PROTOCOLS: &[&str] = &[
        "http",
        "http2",
        "websocket",
        "tls",
        "https",
        "mqtts",
        "dot",
        "mqtt",
        "redis",
        "postgresql",
        "mongodb",
        "mssql",
        "amqp",
        "kafka",
        "memcached",
        "zookeeper",
        "cassandra",
        "stomp",
        "ssh",
        "rdp",
        "smb",
        "socks4",
        "socks5",
        "modbus_tcp",
        "s7",
        "iec104",
        "opcua",
        "dnp3",
        "bgp",
        "ldap",
        "rtmp",
        "dns",
        "sip",
        "stun",
        "turn",
        "rtsp",
        "syslog",
        "xmpp",
        "webdav",
        "ipp",
        "http_connect",
        "doh",
        "grpc_web",
        "soap",
        "upnp",
        "git",
        "irc",
        "rsync",
        "ajp",
        "fastcgi",
        "clickhouse",
        "oracle_tns",
        "bolt",
        "dubbo",
        "thrift",
        "hazelcast",
        "pulsar",
        "rocketmq",
        "java_rmi",
        "jdwp",
        "drda",
        "nsq",
        "bittorrent",
        "bitcoin",
        "monero",
        "openvpn_tcp",
        "pptp",
        "iscsi",
        "nfs",
        "adb",
        "ethernet_ip",
        "fins_tcp",
        "mc_protocol",
        "smpp",
    ];

    /// 原生 UDP 会话可识别的业务协议，跨传输协议的名称在各自清单中独立生效。
    pub const UDP_BUSINESS_PROTOCOLS: &[&str] = &[
        "quic",
        "http3",
        "ntp",
        "snmp",
        "dhcp",
        "tftp",
        "coap",
        "ssdp",
        "syslog",
        "wireguard",
        "dtls",
        "ikev2",
        "radius",
        "rtp",
        "rtcp",
        "bacnet",
        "ipfix",
        "netflow",
        "dns",
        "sip",
        "stun",
        "turn",
        "mdns",
        "llmnr",
        "openvpn_udp",
        "l2tp",
        "vxlan",
        "geneve",
        "gtpu",
        "gtpc",
        "pfcp",
        "dhcpv6",
        "nbns",
        "nat_pmp",
        "pcp",
        "sflow",
        "rip",
        "bfd",
        "hsrp",
        "ptp",
        "mqtt_sn",
        "knx_ip",
        "fins_udp",
        "artnet",
        "sacn",
        "osc",
        "srt",
        "udt",
        "rtp_midi",
        "bittorrent_dht",
        "utp",
        "source_query",
        "bedrock",
        "doq",
        "smb_quic",
        "mqtt_quic",
        "libp2p_quic",
        "moq",
        "rtp_quic",
    ];

    /// 单条提交与清单应用共用名称、备注和入口策略的校验提示。
    pub fn validate_details(&self) -> Result<(), &'static str> {
        if self.label.trim().is_empty() {
            return Err("请填写名称");
        }
        if self.label.len() > 120 || self.label.chars().any(char::is_control) {
            return Err("名称最多 120 字节，且不能包含控制字符");
        }
        if self.note.len() > 360 || self.note.chars().any(char::is_control) {
            return Err("备注最多 360 字节，且不能包含控制字符");
        }
        self.validate_business_protocols()
    }

    /// 首包白名单和目标先发仅适用于同协议原生入口。
    pub fn validate_business_protocols(&self) -> Result<(), &'static str> {
        if !(1..=120).contains(&self.first_data_timeout_secs) {
            return Err("首包超时必须为 1 至 120 秒的整数");
        }
        if self.first_data_timeout_secs != DEFAULT_FIRST_DATA_TIMEOUT_SECS
            && (self.port.is_none() || self.kind != "tcp")
        {
            return Err("仅原生 TCP 入口可设置首包超时");
        }
        if self.business_protocols.is_empty() && !self.server_speaks_first {
            return Ok(());
        }
        if self.port.is_none() || self.udp_policy.is_some() {
            return Err("业务协议和目标先发仅适用于未设置 UDP 响应预算的原生入口");
        }
        use protocol::target::TargetProtocol;
        let allowed = match (self.kind.as_str(), self.target_protocol) {
            ("tcp", None | Some(TargetProtocol::Tcp)) => Self::TCP_BUSINESS_PROTOCOLS,
            ("udp", None | Some(TargetProtocol::Udp)) => Self::UDP_BUSINESS_PROTOCOLS,
            _ => return Err("业务协议和目标先发要求入口与目标均为 TCP 或均为 UDP"),
        };
        if self.server_speaks_first && (self.kind != "tcp" || !self.business_protocols.is_empty()) {
            return Err("目标先发仅适用于未选择业务协议的原生 TCP 入口");
        }
        if self.business_protocols.len() > allowed.len() {
            return Err("业务协议数量超过当前入口支持的协议总数");
        }
        for (index, protocol) in self.business_protocols.iter().enumerate() {
            if !allowed.contains(&protocol.as_str()) {
                return Err("业务协议无效或与入口协议不匹配");
            }
            // 白名单的元素来自上方固定集合，首次重复即返回，无须额外分配。
            if self.business_protocols[..index].contains(protocol) {
                return Err("业务协议不能重复");
            }
        }
        Ok(())
    }
}

/// 校验映射路径、协议组合、目标和监听约束，失败时调用方不可持久化配置。
pub fn validate_mapping(row: &Mapping) -> Result<()> {
    row.validate_details().map_err(anyhow::Error::msg)?;
    protocol::validate_path(&row.path)?;
    provider::validate_native(row)?;
    let settings = row.target_settings();
    protocol::validate_target_endpoint(&row.target)?;
    let visitor_kind = protocol::managed_visitors::Kind::from_name(&row.kind)
        .ok_or_else(|| anyhow::anyhow!("映射类型无效"))?;
    let ingress = visitor_kind.transport();
    settings.validate(ingress)?;
    let target = settings.protocol(ingress);
    if row.port.is_some() {
        ensure!(
            row.udp_policy.is_none() || target == protocol::target::TargetProtocol::Udp,
            "UDP 响应预算仅适用于 UDP 业务目标"
        );
        ensure!(
            row.proxy_protocol.is_none()
                || matches!(
                    (ingress, target),
                    (protocol::Kind::Tcp, protocol::target::TargetProtocol::Tcp)
                        | (protocol::Kind::Udp, protocol::target::TargetProtocol::Udp)
                ),
            "跨协议映射不支持 PROXY 协议"
        );
    } else if visitor_kind == protocol::managed_visitors::Kind::Xtcp {
        ensure!(settings.is_empty(), "XTCP 直连仅支持 TCP 目标");
        protocol::validate_target(row.target.parse()?)?;
    }
    ensure!(
        matches!(row.kind.as_str(), "tcp" | "udp")
            || protocol::PrivateKind::from_name(&row.kind).is_some(),
        "映射类型无效"
    );
    ensure!(
        row.port
            .is_none_or(|port| port != 0 && matches!(row.kind.as_str(), "tcp" | "udp")),
        "原生穿透仅支持非零端口的 TCP 或 UDP"
    );
    if let Some(policy) = row.udp_policy {
        ensure!(
            row.port.is_some()
                && row.kind == "udp"
                && policy.responses <= 1024
                && policy.timeout_ms <= 60_000,
            "仅原生 UDP 映射支持响应预算，最多 1024 个响应和 60000 毫秒"
        );
    }
    ensure!(
        row.proxy_protocol.is_none()
            || (row.port.is_some() && matches!(row.kind.as_str(), "tcp" | "udp")),
        "PROXY 协议仅支持原生 TCP 或 UDP 映射"
    );
    ensure!(
        row.proxy_protocol != Some(protocol::proxy_protocol::Version::V1) || row.kind == "tcp",
        "PROXY v1 仅支持原生 TCP 映射"
    );
    Ok(())
}
