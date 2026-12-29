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

/// 入口没有生效策略时沿用开放行为，不能误报为命中了放行规则。
pub(crate) fn record(
    decision: Option<&AccessDecision<'_>>,
    peer: SocketAddr,
    protocol: SecurityProtocol,
    local_port: u16,
    business: &str,
    client: &str,
) -> (bool, Option<usize>) {
    let Some(hit) = decision else {
        tracing::info!(target: "tunnel_console::gateway", runtime_event = "console.step",
            %peer, ?protocol, local_port, business = %Label(business), client = %Label(client),
            action = "放行", group = "无生效安全组", rule = "未匹配", "安全组准入判定");
        return (true, None);
    };
    let (action, index) = hit.result();
    let allowed = action == AccessAction::Allow;
    tracing::info!(target: "tunnel_console::gateway", runtime_event = "console.step",
        %peer, ?protocol, local_port, business = %Label(business), client = %Label(client),
        scope = hit.scope, group = %Label(hit.group), action = if allowed { "放行" } else { "拦截" },
        rule = %hit, "安全组准入判定");
    (allowed, index)
}
