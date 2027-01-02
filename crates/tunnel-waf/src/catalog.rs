//! WAF 规则库及作用域关联模型。

use crate::{Limits, RuleSet, WafMode};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_RULES: usize = 512;
const MAX_BINDINGS: usize = 4096;
const MAX_CLIENTS: usize = 2048;
const MAX_ENDPOINTS: usize = 256;
const MAX_RULE_BYTES: usize = 4 * 1024 * 1024;
/// 规则库在任意作用域组合后都必须能由引擎一次性编译。
const MAX_TOTAL_RULE_BYTES: usize = 16 * 1024 * 1024;
/// 单次策略提交允许预编译的去重作用域组合数量。
const MAX_VALIDATION_POLICIES: usize = 4096;
/// 预编译组合的累计文本上限，避免规则组合本身造成内存峰值。
const MAX_VALIDATION_BYTES: usize = 64 * 1024 * 1024;

/// 规则库中的一条独立 SecLang 规则。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WafRule {
    pub id: String,
    pub name: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    pub seclang: String,
}

/// 规则可关联的运行作用域。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum WafScope {
    Global,
    Client(String),
    Endpoint(String),
    Mapping(String),
    Management,
}

/// 规则与作用域之间的可撤销关联。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WafBinding {
    pub rule_id: String,
    pub scope: WafScope,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
}

/// 持久化的 WAF 规则库和入口开关。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WafCatalog {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub management_enabled: bool,
    #[serde(default)]
    pub mode: WafMode,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub rules: Vec<WafRule>,
    #[serde(default)]
    pub bindings: Vec<WafBinding>,
    /// 客户端开关。缺省为 false，业务默认继承所属客户端的关闭状态。
    #[serde(default)]
    pub clients: BTreeMap<String, bool>,
    /// Endpoint 入口层开关。缺省为 false，避免未明确启用时执行 Endpoint 规则。
    #[serde(default)]
    pub endpoints: BTreeMap<String, bool>,
    /// 仅用于从 0.0.6 旧全局策略迁移，显式新配置仍按客户端默认关闭。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_route_fallback: bool,
}

impl Default for WafCatalog {
    fn default() -> Self {
        Self {
            enabled: false,
            management_enabled: false,
            mode: WafMode::Block,
            limits: Limits::default(),
            rules: Vec::new(),
            bindings: Vec::new(),
            clients: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            legacy_route_fallback: false,
        }
    }
}

impl WafCatalog {
    /// 校验规则库大小、标识唯一性及所有关联目标。
    pub fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        ensure!(self.rules.len() <= MAX_RULES, "WAF 规则数量超过上限");
        ensure!(
            self.bindings.len() <= MAX_BINDINGS,
            "WAF 规则关联数量超过上限"
        );
        ensure!(
            self.clients.len() <= MAX_CLIENTS,
            "WAF 客户端开关数量超过上限"
        );
        ensure!(
            self.endpoints.len() <= MAX_ENDPOINTS,
            "WAF Endpoint 开关数量超过上限"
        );
        let mut ids = BTreeSet::new();
        let mut total_rule_bytes = 0usize;
        for rule in &self.rules {
            ensure!(valid_id(&rule.id), "WAF 规则标识无效");
            ensure!(
                !rule.name.trim().is_empty() && rule.name.len() <= 160,
                "WAF 规则名称无效"
            );
            ensure!(!rule.seclang.trim().is_empty(), "WAF 规则文本不能为空");
            ensure!(rule.seclang.len() <= MAX_RULE_BYTES, "WAF 单条规则过大");
            total_rule_bytes = total_rule_bytes
                .checked_add(rule.seclang.len())
                .and_then(|size| size.checked_add(1))
                .ok_or_else(|| anyhow::anyhow!("WAF 规则总大小计算溢出"))?;
            ensure!(ids.insert(rule.id.clone()), "WAF 规则标识重复");
        }
        ensure!(
            total_rule_bytes <= MAX_TOTAL_RULE_BYTES,
            "WAF 规则总大小超过上限"
        );
        let mut bindings = BTreeSet::new();
        for binding in &self.bindings {
            ensure!(ids.contains(&binding.rule_id), "WAF 规则关联引用不存在");
            validate_scope(&binding.scope)?;
            match &binding.scope {
                WafScope::Client(client) => ensure!(
                    self.clients.contains_key(client),
                    "WAF 客户端作用域引用不存在"
                ),
                WafScope::Endpoint(endpoint) => ensure!(
                    self.endpoints.contains_key(endpoint),
                    "WAF Endpoint 作用域引用不存在"
                ),
                _ => {}
            }
            ensure!(
                bindings.insert((binding.rule_id.clone(), binding.scope.clone())),
                "WAF 规则与同一作用域的关联重复"
            );
        }
        for client in self.clients.keys() {
            ensure!(valid_id(client), "WAF 客户端标识无效");
        }
        for endpoint in self.endpoints.keys() {
            ensure!(valid_id(endpoint), "WAF Endpoint 标识无效");
        }
        Ok(())
    }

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
        if !self.route_enabled(provider, mapping, override_value) {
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
        for endpoint in endpoints {
            if endpoint.is_empty() {
                continue;
            }
            if self.endpoints.get(endpoint).copied().unwrap_or(false) {
                scopes.push(WafScope::Endpoint(endpoint.to_owned()));
            }
        }
        scopes.push(WafScope::Mapping(mapping.to_owned()));
        Some(self.named_rules(scopes))
    }

    fn compose<I>(&self, scopes: I) -> String
    where
        I: IntoIterator<Item = WafScope>,
    {
        self.named_rules(scopes).text
    }

    fn named_rules(&self, scopes: impl IntoIterator<Item = WafScope>) -> RuleSet {
        let mut used = BTreeSet::new();
        let mut rules = RuleSet::default();
        // 作用域顺序固定为调用方传入的顺序，同一作用域内保留绑定数组顺序。
        // SecLang 规则可能通过阶段和链式动作相互影响，不能用集合迭代顺序替代配置顺序。
        for scope in scopes.into_iter().take(256) {
            for binding in self
                .bindings
                .iter()
                .filter(|binding| binding.enabled && binding.scope == scope)
            {
                if !used.insert(binding.rule_id.clone()) {
                    continue;
                }
                if let Some(rule) = self
                    .rules
                    .iter()
                    .find(|rule| rule.enabled && rule.id == binding.rule_id)
                {
                    rules.append(rule);
                }
            }
        }
        rules
    }

    /// 返回提交前需要预编译的实际作用域组合。
    ///
    /// `Mapping` 作用域的目标来自外部 `PublicRoute` 表，目录本身无法查询该表。
    /// 这里只接受合法的路由标识，运行时只会为当前请求解析出的同名映射组合规则，
    /// 因而孤儿绑定不会被执行。客户端作用域目标则由本目录的 `clients` 映射校验。
    pub fn validation_seclang(&self) -> Result<Vec<String>> {
        let mut texts = BTreeSet::new();
        let mut total_bytes = 0usize;
        let all = self
            .rules
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| rule.seclang.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        add_validation_policy(&mut texts, all, &mut total_bytes)?;
        if self.enabled {
            add_validation_policy(
                &mut texts,
                self.compose([WafScope::Global]),
                &mut total_bytes,
            )?;
        }
        if self.management_enabled {
            add_validation_policy(
                &mut texts,
                self.management_seclang().unwrap_or_default(),
                &mut total_bytes,
            )?;
        }
        let mappings = self
            .bindings
            .iter()
            .filter(|binding| binding.enabled)
            .filter_map(|binding| match &binding.scope {
                WafScope::Mapping(mapping) => Some(mapping.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let bound_clients = self
            .bindings
            .iter()
            .filter(|binding| binding.enabled)
            .filter_map(|binding| match &binding.scope {
                WafScope::Client(client) => Some(client.as_str()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let enabled_clients = self
            .clients
            .iter()
            .filter_map(|(client, enabled)| {
                (*enabled && bound_clients.contains(client.as_str())).then_some(client.clone())
            })
            .collect::<Vec<_>>();
        ensure!(
            mappings
                .len()
                .checked_mul(enabled_clients.len())
                .is_some_and(|count| count <= MAX_VALIDATION_POLICIES),
            "WAF 作用域组合数量超过上限"
        );
        for mapping in mappings {
            let mut mapping_scopes = Vec::with_capacity(2);
            if self.enabled {
                mapping_scopes.push(WafScope::Global);
            }
            mapping_scopes.push(WafScope::Mapping(mapping.clone()));
            add_validation_policy(&mut texts, self.compose(mapping_scopes), &mut total_bytes)?;
            for client in &enabled_clients {
                let mut scopes = Vec::with_capacity(3);
                if self.enabled {
                    scopes.push(WafScope::Global);
                }
                scopes.push(WafScope::Client(client.clone()));
                scopes.push(WafScope::Mapping(mapping.clone()));
                add_validation_policy(&mut texts, self.compose(scopes), &mut total_bytes)?;
            }
        }
        for client in enabled_clients {
            let mut scopes = Vec::with_capacity(2);
            if self.enabled {
                scopes.push(WafScope::Global);
            }
            scopes.push(WafScope::Client(client));
            add_validation_policy(&mut texts, self.compose(scopes), &mut total_bytes)?;
        }
        Ok(texts.into_iter().collect())
    }
}

fn add_validation_policy(
    policies: &mut BTreeSet<String>,
    text: String,
    total_bytes: &mut usize,
) -> Result<()> {
    if text.trim().is_empty() {
        return Ok(());
    }
    let added = text.len();
    if !policies.insert(text) {
        return Ok(());
    }
    *total_bytes = total_bytes
        .checked_add(added)
        .ok_or_else(|| anyhow::anyhow!("WAF 预编译组合大小计算溢出"))?;
    ensure!(
        policies.len() <= MAX_VALIDATION_POLICIES,
        "WAF 作用域组合数量超过上限"
    );
    ensure!(
        *total_bytes <= MAX_VALIDATION_BYTES,
        "WAF 预编译组合大小超过上限"
    );
    Ok(())
}

fn enabled_by_default() -> bool {
    true
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn validate_scope(scope: &WafScope) -> Result<()> {
    match scope {
        WafScope::Client(value) | WafScope::Endpoint(value) | WafScope::Mapping(value) => {
            ensure!(valid_id(value), "WAF 作用域标识无效");
        }
        WafScope::Global | WafScope::Management => {}
    }
    Ok(())
}
