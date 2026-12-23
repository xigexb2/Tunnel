use super::Route;
use anyhow::Result;
use std::net::IpAddr;
use tunnel_storage::SecurityProtocol;

impl Route {
    pub(super) async fn admit_user(&self, source: IpAddr) -> Result<()> {
        self.hooks
            .admit_user(
                &self.state,
                &self.owner,
                (&self.mapping).into(),
                source,
                None,
            )
            .await
    }

    /// 返回来源准入结果及命中的安全组规则索引。
    pub(super) fn access_decision(
        &self,
        ip: IpAddr,
        protocol: SecurityProtocol,
    ) -> (bool, Option<usize>) {
        self.access.as_ref().map_or((true, None), |access| {
            let (action, rule) = access.decision_for(ip, Some(protocol), self.mapping.port);
            (action == tunnel_storage::AccessAction::Allow, rule)
        })
    }
}
