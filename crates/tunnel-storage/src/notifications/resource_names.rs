//! 通知展示名称按账号隔离解析。持久告警仍按资源键追踪，消息在入队时固定名称。

use super::{
    AlertObservation, AlertRule, Database, NativeTransaction, Result,
    native::{query_for, text},
    native_read, native_transaction,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Source {
    Client,
    Endpoint,
    Certificate,
    Native,
    Public,
    Route,
}

impl Source {
    fn for_event(event: &str) -> Option<Self> {
        match event {
            "device_offline" | "certificate_expiry" => Some(Self::Client),
            event if super::RulePolicy::is_client_metric(event) => Some(Self::Client),
            event if is_endpoint_event(event) => Some(Self::Endpoint),
            "public_domain_certificate_expiry" => Some(Self::Certificate),
            "mapping_apply_failed" | "native_target_unhealthy" => Some(Self::Native),
            "public_target_unhealthy" => Some(Self::Public),
            "p2p_fallback" => Some(Self::Route),
            _ => None,
        }
    }

    /// 只拼接固定查询片段与参数占位符，资源键和账号分别绑定。
    fn query(self, count: usize) -> String {
        let select = match self {
            Self::Client => {
                "SELECT c.id,c.label FROM clients c JOIN client_owners o
                ON o.client_id=c.id WHERE o.owner=? AND c.id"
            }
            Self::Endpoint => "SELECT id,name FROM ingress_endpoint_nodes WHERE id",
            Self::Certificate => {
                "SELECT resource_id,host FROM public_domain_certificates
                WHERE owner=? AND resource_id"
            }
            Self::Native => "SELECT path,label FROM native_routes WHERE owner=? AND path",
            Self::Public => "SELECT id,settings FROM public_routes WHERE owner=? AND id",
            Self::Route => "SELECT path,label FROM account_routes WHERE owner=? AND path",
        };
        format!("{select} IN ({})", vec!["?"; count].join(","))
    }
}

/// 配额规则可覆盖两类路径。每一类数据源只查询一次当前页涉及的键。
fn sources(event: &str) -> impl Iterator<Item = Source> {
    Source::for_event(event).into_iter().chain(
        (event == "route_quota_threshold")
            .then_some([Source::Native, Source::Route])
            .into_iter()
            .flatten(),
    )
}

#[derive(Default)]
pub(super) struct Names(BTreeMap<Source, HashMap<String, String>>);

impl Names {
    pub(super) fn get(&self, event: &str, key: &str) -> String {
        for source in sources(event) {
            if let Some(label) = self.0.get(&source).and_then(|names| names.get(key)) {
                // 公网路由名称保存在结构化配置中，只提取名称，避免错误时回显配置。
                #[derive(serde::Deserialize)]
                struct PublicName {
                    label: String,
                }
                let public;
                let name = if source == Source::Public {
                    public = serde_json::from_str::<PublicName>(label).ok();
                    public.as_ref().map_or("", |row| row.label.trim())
                } else {
                    label.trim()
                };
                if !name.is_empty()
                    && !name.chars().any(char::is_control)
                    && uuid::Uuid::try_parse(name).is_err()
                {
                    return name.to_owned();
                }
                return match source {
                    Source::Client => "未命名客户端",
                    Source::Endpoint => "未命名 Endpoint",
                    Source::Certificate => "公网域名证书",
                    Source::Public => "未命名业务路由",
                    _ => "未命名映射",
                }
                .to_owned();
            }
        }
        match event {
            "device_offline" | "certificate_expiry" => "客户端已移除",
            event if super::RulePolicy::is_client_metric(event) => "客户端已移除",
            event if is_endpoint_event(event) => "Endpoint 已移除",
            "public_domain_certificate_expiry" => "域名证书已移除",
            "public_target_unhealthy" => "业务路由已移除",
            "mapping_apply_failed"
            | "native_target_unhealthy"
            | "p2p_fallback"
            | "route_quota_threshold" => "映射已移除",
            "job_failed" => match key {
                "collect" => "归集历史流量",
                "retention" => "清理过期历史",
                _ => "定时任务",
            },
            "database_unavailable" => "服务端数据库",
            "flow_collection_delayed" => "流量统计",
            "gateway_certificate_expiry" | "gateway_rotation_failed" => "网关证书",
            _ => "隧道网关",
        }
        .to_owned()
    }
}

fn is_endpoint_event(event: &str) -> bool {
    matches!(
        event,
        "endpoint_offline"
            | "endpoint_heartbeat_timeout"
            | "endpoint_certificate_expiry"
            | "endpoint_ingress_apply_failed"
            | "endpoint_ingress_lease_expired"
            | "endpoint_waf_blocked"
            | "endpoint_security_blocked"
            | "endpoint_direct_fallback"
            | "endpoint_waf_enabled"
            | "endpoint_waf_disabled"
    )
}

impl Database {
    pub(super) async fn notification_names<'a>(
        &self,
        owner: &str,
        items: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Result<Names> {
        let mut grouped = BTreeMap::<Source, BTreeSet<&str>>::new();
        for (event, key) in items {
            for source in sources(event) {
                grouped.entry(source).or_default().insert(key);
            }
        }
        let mut result = Names::default();
        for (source, keys) in grouped {
            let statement = source.query(keys.len());
            let sql = self.adapt_sql(&statement);
            let rows: Vec<(String, String)> = native_read!(self, pool, {
                let mut query = query_for(pool, &sql);
                if source != Source::Endpoint {
                    query = query.bind(owner);
                }
                for key in &keys {
                    query = query.bind(*key);
                }
                query
                    .try_map(|row| Ok((text(&row, 0)?, text(&row, 1)?)))
                    .fetch_all(pool)
                    .await?
            });
            result.0.insert(source, rows.into_iter().collect());
        }
        Ok(result)
    }

    pub(super) async fn fill_rule_names(&self, owner: &str, rules: &mut [AlertRule]) -> Result<()> {
        let names = self
            .notification_names(
                owner,
                rules
                    .iter()
                    .filter_map(|rule| Some((rule.event_type.as_str(), rule.resource.as_deref()?))),
            )
            .await?;
        for rule in rules {
            rule.resource_name = rule
                .resource
                .as_deref()
                .map(|key| names.get(&rule.event_type, key));
        }
        Ok(())
    }

    /// 预览与实际投递共用展示名称规则，未知资源不回显原始编号。
    pub async fn notification_resource_name(
        &self,
        owner: &str,
        event_type: &str,
        resource: &str,
    ) -> Result<String> {
        let names = self
            .notification_names(owner, std::iter::once((event_type, resource)))
            .await?;
        Ok(names.get(event_type, resource))
    }

    /// 只有状态变化需要投递时才查找名称。直接使用当前事务，不为每个渠道重复读取。
    pub(super) async fn notification_name_tx(
        &self,
        tx: &mut NativeTransaction,
        observation: &AlertObservation,
        alert_id: &str,
    ) -> Result<String> {
        let mut names = Names::default();
        for source in sources(&observation.event_type) {
            let statement = source.query(1);
            let sql = self.adapt_sql(&statement);
            let row: Option<(String, String)> = native_transaction!(tx, connection, {
                let mut query = query_for(&mut *connection, &sql);
                if source != Source::Endpoint {
                    query = query.bind(&observation.owner);
                }
                query
                    .bind(&observation.resource)
                    .try_map(|row| Ok((text(&row, 0)?, text(&row, 1)?)))
                    .fetch_optional(connection)
                    .await?
            });
            if let Some((key, label)) = row {
                names.0.entry(source).or_default().insert(key, label);
                break;
            }
        }
        // 路由或证书被删除后，解除通知优先沿用同一告警上次触发时已入队的名称。
        if names.0.is_empty()
            && !observation.active
            && matches!(
                observation.event_type.as_str(),
                "native_target_unhealthy"
                    | "public_target_unhealthy"
                    | "public_domain_certificate_expiry"
            )
        {
            let prior: Option<String> = native_transaction!(tx, connection, {
                query_for(&mut *connection, &self.sql(
                    "SELECT message FROM notification_deliveries WHERE owner=? AND alert_id=? AND source='fault'
                     ORDER BY created_at DESC,id DESC LIMIT 1"))
                    .bind(&observation.owner).bind(alert_id)
                    .try_map(|row|text(&row,0)).fetch_optional(connection).await?
            });
            if let Some(message) =
                prior.and_then(|raw| super::NotificationMessage::parse(&raw).ok())
                && !message.resource.is_empty()
                && uuid::Uuid::try_parse(&message.resource).is_err()
            {
                return Ok(message.resource);
            }
        }
        let mut name = names.get(&observation.event_type, &observation.resource);
        // 消息资源字段限制为 128 字节，超长主机名按 UTF-8 字符边界截断。
        if name.len() > 128 {
            name.truncate(name.floor_char_boundary(125));
            name.push('…');
        }
        Ok(name)
    }
}
