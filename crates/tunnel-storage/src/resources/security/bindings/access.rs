//! 统一组合已保存的入口策略和即将发布的原生映射策略。

use super::{AccessPolicy, AccessPolicySet, SecurityGroup};
use crate::{Database, Mapping, PublicRoute, SERVER_PROVIDER, repository::native_read};
use anyhow::{Context, Result, ensure};
use tunnel_protocol::endpoint_ingress::SecurityRule as EndpointSecurityRule;

impl Database {
    /// 公开入口与直连协商使用同一份分层逻辑，快照按编译后的规则顺序导出。
    pub async fn endpoint_ingress_security_rules(
        &self,
        owner: &str,
        client_id: &str,
        endpoint_id: &str,
        path: &str,
    ) -> Result<Vec<EndpointSecurityRule>> {
        let policies = self
            .layered_access(owner, path, Some(client_id), true, true, Some(endpoint_id))
            .await?;
        policies.map_or_else(|| Ok(Vec::new()), |policies| policies.endpoint_rules())
    }

    /// 只对当前认证的入口求值。授权检查期间路由删除、停用或移出该入口时拒绝请求。
    pub async fn route_access_for_endpoint(
        &self,
        owner: &str,
        path: &str,
        endpoint_id: &str,
    ) -> Result<Option<AccessPolicy>> {
        let id = PublicRoute::runtime_id(path).context("端点授权需要公网路由路径")?;
        let route = self
            .public_route(owner, id)
            .await?
            .context("端点入口路由已撤销")?;
        ensure!(
            route.config.enabled
                && route
                    .config
                    .ingress_endpoints
                    .iter()
                    .any(|id| id == endpoint_id),
            "端点不属于该公网路由"
        );
        let policies = self
            .layered_access(
                owner,
                path,
                Some(&route.config.provider),
                true,
                true,
                Some(endpoint_id),
            )
            .await?;
        Ok(policies.map(|set| set.as_policy()))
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
                    None,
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
            None,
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
        endpoint_id: Option<&str>,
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
        let endpoint = match endpoint_id {
            Some(id) => self.endpoint_policies(owner, id).await?,
            None => Vec::new(),
        };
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
