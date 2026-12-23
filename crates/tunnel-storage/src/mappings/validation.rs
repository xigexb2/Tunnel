use crate::{Mapping, mappings::provider};
use anyhow::{Result, ensure};
use tunnel_protocol as protocol;

/// 校验映射路径、协议组合、目标和监听约束，失败时调用方不可持久化配置。
pub fn validate_mapping(row: &Mapping) -> Result<()> {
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
        (matches!(row.kind.as_str(), "tcp" | "udp")
            || protocol::PrivateKind::from_name(&row.kind).is_some())
            && !row.label.trim().is_empty()
            && row.label.len() <= 120,
        "映射类型或名称无效"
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
