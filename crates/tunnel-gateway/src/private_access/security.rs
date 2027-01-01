//! 记录实际准入决策，禁止从管理列表的第一条绑定反推规则。

use std::{fmt, net::SocketAddr};
use tunnel_storage::{AccessAction, AccessDecision, SecurityProtocol};

/// 标签只展示可打印字符，避免通过名称向终端注入换行或控制指令。
struct Label<'a>(&'a str);

impl fmt::Display for Label<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars().filter(|c| !c.is_control()).take(120) {
            fmt::Write::write_char(f, c)?;
        }
        Ok(())
    }
}

/// 记录安全组准入的主体、位置、操作和最终业务状态。
pub(crate) fn record(
    decision: Option<&AccessDecision<'_>>,
    peer: SocketAddr,
    protocol: SecurityProtocol,
    local_port: u16,
    business: &str,
    client: &str,
) -> (bool, Option<usize>) {
    let source_ip = peer.ip().to_string();
    let source_port = peer.port();
    let Some(hit) = decision else {
        tracing::info!(target: "tunnel_audit::gateway",
            audit_event = "security.admission", actor_type = "visitor", actor_id = %peer,
            source_ip = %source_ip, source_port, destination_port = local_port,
            resource_type = "mapping", resource_name = %Label(business), client_id = %Label(client),
            protocol = ?protocol, operation = "tunnel.connect", decision = "allow",
            status = "allowed", outcome = "success", policy_scope = "none",
            policy_group = "none", policy_rule = "none");
        return (true, None);
    };
    let (action, index) = hit.result();
    let allowed = action == AccessAction::Allow;
    tracing::info!(target: "tunnel_audit::gateway",
        audit_event = "security.admission", actor_type = "visitor", actor_id = %peer,
        source_ip = %source_ip, source_port, destination_port = local_port,
        resource_type = "mapping", resource_name = %Label(business), client_id = %Label(client),
        protocol = ?protocol, operation = "tunnel.connect",
        decision = if allowed { "allow" } else { "deny" },
        status = if allowed { "allowed" } else { "blocked" },
        outcome = if allowed { "success" } else { "intercepted" },
        policy_scope = %hit.scope, policy_group = %Label(hit.group), policy_rule = %hit);
    (allowed, index)
}
