//! WAF 作用域组合。业务显式开关优先，客户端和当前端点可以分别启用入口检查。

use super::{RuleSet, WafCatalog, WafScope};

impl WafCatalog {
    /// 计算业务路由是否启用 WAF。映射覆盖优先，缺少客户端配置时默认关闭。
    pub fn route_enabled(
        &self,
        provider: &str,
        mapping: &str,
        override_value: Option<bool>,
    ) -> bool {
        override_value.unwrap_or_else(|| {
            self.clients
                .get(provider)
                .copied()
                .unwrap_or(self.legacy_route_fallback && self.enabled)
        }) && !mapping.is_empty()
    }

    /// 计算管理台应使用的规则文本。全局规则只有在全局作用域开启时才加入。
    pub fn management_seclang(&self) -> Option<String> {
        self.management_rules().map(|rules| rules.text)
    }

    /// 同一次快照同时生成规则文本及行号到规则名称的映射。
    pub fn management_rules(&self) -> Option<RuleSet> {
        if !self.management_enabled {
            return None;
        }
        let mut scopes = Vec::with_capacity(2);
        if self.enabled {
            scopes.push(WafScope::Global);
        }
        scopes.push(WafScope::Management);
        Some(self.named_rules(scopes))
    }

    /// 计算业务路由应使用的规则文本。
    pub fn route_seclang(
        &self,
        provider: &str,
        mapping: &str,
        override_value: Option<bool>,
    ) -> Option<String> {
        self.route_rules(provider, mapping, override_value)
            .map(|rules| rules.text)
    }

    /// 计算包含 Endpoint 入口作用域的业务规则文本。
    pub fn route_seclang_with_endpoint(
        &self,
        provider: &str,
        mapping: &str,
        endpoint: &str,
        override_value: Option<bool>,
    ) -> Option<String> {
        self.route_rules_with_endpoint(provider, mapping, Some(endpoint), override_value)
            .map(|rules| rules.text)
    }

    /// 保留作用域内的规则名称，用于运行时日志追踪。
    pub fn route_rules(
        &self,
        provider: &str,
        mapping: &str,
        override_value: Option<bool>,
    ) -> Option<RuleSet> {
        self.route_rules_with_endpoint(provider, mapping, None, override_value)
    }

    /// 计算包含 Endpoint 入口层的业务规则文本。
    pub fn route_rules_with_endpoint(
        &self,
        provider: &str,
        mapping: &str,
        endpoint: Option<&str>,
        override_value: Option<bool>,
    ) -> Option<RuleSet> {
        self.route_rules_with_endpoints(provider, mapping, endpoint.into_iter(), override_value)
    }

    /// 计算包含多个 Endpoint 入口层的业务规则文本。
    pub fn route_rules_with_endpoints<'a, I>(
        &self,
        provider: &str,
        mapping: &str,
        endpoints: I,
        override_value: Option<bool>,
    ) -> Option<RuleSet>
    where
        I: IntoIterator<Item = &'a str>,
    {
        if mapping.is_empty() || override_value == Some(false) {
            return None;
        }
        let enabled_endpoints = endpoints
            .into_iter()
            .filter(|id| !id.is_empty() && self.endpoints.get(*id).copied().unwrap_or(false));
        let mut enabled_endpoints = enabled_endpoints.peekable();
        if !self.route_enabled(provider, mapping, override_value)
            && enabled_endpoints.peek().is_none()
        {
            return None;
        }
        let client_enabled = self.clients.get(provider).copied().unwrap_or(false);
        let mut scopes = Vec::new();
        if self.enabled {
            scopes.push(WafScope::Global);
        }
        if client_enabled {
            scopes.push(WafScope::Client(provider.to_owned()));
        }
        scopes.extend(enabled_endpoints.map(|id| WafScope::Endpoint(id.to_owned())));
        scopes.push(WafScope::Mapping(mapping.to_owned()));
        Some(self.named_rules(scopes))
    }
}
