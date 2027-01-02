//! 统一组合已保存的入口策略和即将发布的原生映射策略。

use super::super::AccessAction;
use super::{AccessPolicy, AccessPolicySet, SecurityGroup};
use crate::{Database, Mapping, PublicRoute, SERVER_PROVIDER, repository::native_read};
use anyhow::{Result, ensure};
use tunnel_protocol::endpoint_ingress::{
    SecurityAction as EndpointSecurityAction, SecurityRule as EndpointSecurityRule,
};

impl Database {
    /// 为 Endpoint 公网入口生成可在本地执行的安全组快照。
    ///
    /// 服务端仍会执行完整的四层安全组判定。本快照只作为入口前置拦截，
    /// 对无法精确表达的默认动作采用拒绝优先的安全策略，避免端点成为绕过点。
    pub async fn endpoint_ingress_security_rules(
        &self,
        owner: &str,
        client_id: &str,
        endpoint_id: &str,
        path: &str,
    ) -> Result<Vec<EndpointSecurityRule>> {
        let mut groups: Vec<SecurityGroup> = Vec::new();

        let global_statement = self.sql(
            "SELECT id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules
             FROM ingress_security_groups
             WHERE global_enabled=1 AND enabled=1
             ORDER BY global_order,id",
        );
        groups.extend(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*global_statement))
                .fetch_all(pool)
                .await?
        }));

        let client_statement = self.sql(
            "SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules
             FROM ingress_security_client_bindings b
             JOIN ingress_security_groups g ON b.group_id=g.id
             WHERE b.owner=? AND b.client_id=? AND g.enabled=1
             ORDER BY g.global_order,b.bind_order,g.id",
        );
        groups.extend(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*client_statement))
                .bind(owner)
                .bind(client_id)
                .fetch_all(pool)
                .await?
        }));

        let endpoint_statement = self.sql(
            "SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules
             FROM ingress_security_endpoint_bindings b
             JOIN ingress_security_groups g ON b.group_id=g.id
             WHERE b.owner=? AND b.endpoint_id=? AND g.enabled=1
             ORDER BY g.global_order,b.bind_order,g.id",
        );
        groups.extend(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*endpoint_statement))
                .bind(owner)
                .bind(endpoint_id)
                .fetch_all(pool)
                .await?
        }));

        let route_statement = self.sql(
            "SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules
             FROM ingress_security_bindings b
             JOIN ingress_security_groups g ON b.group_id=g.id
             WHERE b.owner=? AND b.path=? AND g.enabled=1
             ORDER BY g.global_order,b.bind_order,g.id",
        );
        groups.extend(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*route_statement))
                .bind(owner)
                .bind(path)
                .fetch_all(pool)
                .await?
        }));

        if groups.is_empty() {
            return Ok(Vec::new());
        }

        let mut deny = Vec::new();
        let mut allow = Vec::new();
        let mut has_default_deny = false;
        for group in groups {
            has_default_deny |= group.config.default_action == AccessAction::Deny;
            for rule in group.config.rules.into_iter().filter(|rule| rule.enabled) {
                let converted = EndpointSecurityRule {
                    action: match rule.action {
                        AccessAction::Allow => EndpointSecurityAction::Allow,
                        AccessAction::Deny => EndpointSecurityAction::Deny,
                    },
                    cidr: rule.cidr,
                    protocol: rule.protocol.map(endpoint_protocol_name),
                    port_start: rule.port_start,
                    port_end: rule.port_end,
                };
                if converted.action == EndpointSecurityAction::Deny {
                    deny.push(converted);
                } else {
                    allow.push(converted);
                }
            }
        }

        // Endpoint 规则只支持首条命中语义。先放置所有拒绝规则，
        // 再放行明确允许的来源，最后使用双栈兜底动作保证默认拒绝不会丢失。
        let mut output = deny;
        output.extend(allow);
        let fallback_action = if has_default_deny {
            EndpointSecurityAction::Deny
        } else {
            EndpointSecurityAction::Allow
        };
        for cidr in ["0.0.0.0/0", "::/0"] {
            output.push(EndpointSecurityRule {
                action: fallback_action,
                cidr: cidr.to_owned(),
                protocol: None,
                port_start: None,
                port_end: None,
            });
        }
        ensure!(
            output.len() <= tunnel_protocol::endpoint_ingress::MAX_SECURITY_RULES,
            "Endpoint 入口安全组规则超过下发上限"
        );
        Ok(output)
    }

    /// 公网路由使用保留路径，绑定和客户端归属分别来自运行路径和公网路由表。
    pub async fn route_access_set(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Option<AccessPolicySet>> {
        if let Some(id) = path.strip_prefix(PublicRoute::RUNTIME_PREFIX) {
            let Some(route) = self.public_route(owner, id).await? else {
                return Ok(None);
            };
            return self
                .layered_access(
                    owner,
                    path,
                    Some(route.config.provider.as_str()),
                    true,
                    true,
                    &route.config.ingress_endpoints,
                )
                .await;
        }
        match self.mapping(owner, path).await? {
            Some(row) => self.mapping_access_set(owner, &row).await,
            None => self.global_access_set().await,
        }
    }

    /// 端口预留发生在事务提交之前，必须使用本次提交的提供端和开关生成快照。
    pub async fn mapping_access(&self, owner: &str, row: &Mapping) -> Result<Option<AccessPolicy>> {
        Ok(self
            .mapping_access_set(owner, row)
            .await?
            .map(|set| set.as_policy()))
    }

    async fn mapping_access_set(
        &self,
        owner: &str,
        row: &Mapping,
    ) -> Result<Option<AccessPolicySet>> {
        self.layered_access(
            owner,
            &row.path,
            (row.provider != SERVER_PROVIDER).then_some(row.provider.as_str()),
            row.apply_global_security_group,
            row.apply_client_security_group,
            &[],
        )
        .await
    }

    async fn layered_access(
        &self,
        owner: &str,
        path: &str,
        provider: Option<&str>,
        mut apply_global: bool,
        apply_client: bool,
        endpoint_ids: &[String],
    ) -> Result<Option<AccessPolicySet>> {
        if let Some(id) = provider.filter(|_| apply_global) {
            let statement = self.sql("SELECT apply_global_security_group FROM clients WHERE id=?");
            apply_global = native_read!(self, pool, {
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*statement))
                    .bind(id)
                    .fetch_one(pool)
                    .await?
                    != 0
            });
        }
        let global = self
            .global_security_policies()
            .await?
            .into_iter()
            .filter(|item| apply_global || item.forced)
            .map(|item| item.policy)
            .collect();
        let client = match provider.filter(|_| apply_client) {
            Some(id) => self.client_policies(owner, id).await?,
            None => Vec::new(),
        };
        let mut endpoint = Vec::new();
        for endpoint_id in endpoint_ids {
            endpoint.extend(self.endpoint_policies(owner, endpoint_id).await?);
        }
        let statement = self.sql(
            "SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules
             FROM ingress_security_bindings b JOIN ingress_security_groups g ON b.group_id=g.id
             WHERE b.owner=? AND b.path=? AND g.enabled=1 ORDER BY g.global_order,b.bind_order,g.id",
        );
        let groups: Vec<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_all(pool)
                .await?
        });
        let route = groups
            .into_iter()
            .map(|group| AccessPolicy::compile(&group.config))
            .collect::<Result<Vec<_>>>()?;
        let set = AccessPolicySet::from_layers([global, client, endpoint, route]);
        Ok((!set.is_empty()).then_some(set))
    }

    /// 为既有入口返回保留分层语义的单策略适配。
    pub async fn route_access(&self, owner: &str, path: &str) -> Result<Option<AccessPolicy>> {
        Ok(self
            .route_access_set(owner, path)
            .await?
            .map(|set| set.as_policy()))
    }

    /// 读取已启用的全局安全组。
    pub async fn global_access(&self, _owner: &str) -> Result<Option<AccessPolicy>> {
        Ok(self.global_access_set().await?.map(|set| set.as_policy()))
    }

    /// 读取客户端显式绑定策略。
    pub async fn client_access(
        &self,
        owner: &str,
        client_id: &str,
    ) -> Result<Option<AccessPolicy>> {
        let policies = self.client_policies(owner, client_id).await?;
        Ok((!policies.is_empty())
            .then(|| AccessPolicySet::from_layers([Vec::new(), policies]).as_policy()))
    }

    async fn client_policies(&self, owner: &str, client_id: &str) -> Result<Vec<AccessPolicy>> {
        let statement = self.sql("SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules FROM ingress_security_client_bindings b JOIN ingress_security_groups g ON b.group_id=g.id WHERE b.owner=? AND b.client_id=? AND g.enabled=1 ORDER BY g.global_order,b.bind_order,g.id");
        let groups: Vec<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(client_id)
                .fetch_all(pool)
                .await?
        });
        groups
            .into_iter()
            .map(|group| AccessPolicy::compile(&group.config))
            .collect()
    }

    async fn endpoint_policies(&self, owner: &str, endpoint_id: &str) -> Result<Vec<AccessPolicy>> {
        let statement = self.sql("SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules FROM ingress_security_endpoint_bindings b JOIN ingress_security_groups g ON b.group_id=g.id WHERE b.owner=? AND b.endpoint_id=? AND g.enabled=1 ORDER BY g.global_order,b.bind_order,g.id");
        let groups: Vec<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(endpoint_id)
                .fetch_all(pool)
                .await?
        });
        groups
            .into_iter()
            .map(|group| AccessPolicy::compile(&group.config))
            .collect()
    }

    /// 读取指定 Endpoint 的安全组策略，供公网入口运行时组合。
    pub async fn endpoint_access(
        &self,
        owner: &str,
        endpoint_id: &str,
    ) -> Result<Option<AccessPolicy>> {
        let policies = self.endpoint_policies(owner, endpoint_id).await?;
        Ok((!policies.is_empty())
            .then(|| AccessPolicySet::from_layers([Vec::new(), Vec::new(), policies]).as_policy()))
    }
}

fn endpoint_protocol_name(protocol: super::super::SecurityProtocol) -> String {
    match protocol {
        // Tcpmux 在 Endpoint 入口层使用统一的 TCP 监听器。
        super::super::SecurityProtocol::Tcpmux => "tcp".to_owned(),
        value => format!("{value:?}").to_ascii_lowercase(),
    }
}
