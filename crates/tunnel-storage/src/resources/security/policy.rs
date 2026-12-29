//! 使用同一份编译快照完成访问判定并提供可审计的匹配依据。

use super::{
    AccessAction, CompiledRule, MAX_RULES, SecurityGroupInput, SecurityProtocol, SourceLookup,
};
use anyhow::{Context, Result, ensure};
use std::{fmt, net::IpAddr, sync::Arc};

/// 预编译的访问控制策略，可按实际来源和协议反复判断
#[derive(Clone)]
pub struct AccessPolicy {
    name: Arc<str>,
    rules: Vec<CompiledRule>,
    default: AccessAction,
    delegate: Option<Arc<AccessPolicySet>>,
}

/// 按顺序组合多个全局安全组的运行态策略。
///
/// 每个策略先尝试匹配自身规则。首个命中的规则立即决定动作。所有规则都未命中时，
/// 使用最后一个安全组的默认动作。这样可以把全局安全组拆成有序的规则片段，避免前面
/// 安全组的默认动作遮蔽后续安全组中的更高优先级来源规则。
#[derive(Clone, Default)]
pub struct AccessPolicySet {
    layers: Vec<Vec<AccessPolicy>>,
}

/// 全局安全组编译后的策略及其强制标记。
#[derive(Clone)]
pub struct GlobalSecurityPolicy {
    pub policy: AccessPolicy,
    pub forced: bool,
}

impl AccessPolicySet {
    /// 将分层策略适配为既有单策略接口，保留完整的分层求值行为。
    pub fn as_policy(&self) -> AccessPolicy {
        AccessPolicy {
            name: Arc::default(),
            rules: Vec::new(),
            default: AccessAction::Deny,
            delegate: Some(Arc::new(self.clone())),
        }
    }
    /// 按调用方提供的顺序创建策略集合。
    pub fn new(policies: impl IntoIterator<Item = AccessPolicy>) -> Self {
        Self {
            layers: vec![policies.into_iter().collect()],
        }
    }

    /// 按父层到子层创建策略链。每层内按调用方给出的顺序执行，父层未命中规则时才继续子层。
    pub fn from_layers(layers: impl IntoIterator<Item = Vec<AccessPolicy>>) -> Self {
        Self {
            layers: layers.into_iter().collect(),
        }
    }

    /// 返回策略集合是否为空。
    pub fn is_empty(&self) -> bool {
        self.layers.iter().all(Vec::is_empty)
    }

    /// 按安全组顺序执行来源、协议和端口判定。
    pub fn decision_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> (AccessAction, Option<usize>) {
        self.inspect_for(ip, protocol, local_port).result()
    }

    /// 首次命中显式规则立即结束。没有命中时，保留最后一个组的默认动作和来源。
    pub fn inspect_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> AccessDecision<'_> {
        let source = SourceLookup::new(ip);
        let mut fallback = AccessDecision {
            action: AccessAction::Deny,
            group: "",
            scope: "",
            rule: None,
        };
        for (layer, policies) in self.layers.iter().enumerate() {
            for policy in policies {
                let mut decision = policy.inspect(&source, ip, protocol, local_port);
                decision.scope = match layer {
                    0 => "全局",
                    1 => "客户端",
                    _ => "穿透业务",
                };
                if decision.rule.is_some() {
                    return decision;
                }
                fallback = decision;
            }
        }
        fallback
    }

    /// 按策略集合判断来源是否放行。
    pub fn allows_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> bool {
        self.decision_for(ip, protocol, local_port).0 == AccessAction::Allow
    }
}

impl AccessPolicy {
    /// 停用的安全组与无放行规则的默认拒绝组共享此运行态表示。
    pub fn denies_all_sources(&self) -> bool {
        if let Some(delegate) = &self.delegate {
            return delegate
                .layers
                .iter()
                .all(|layer| layer.iter().all(Self::denies_all_sources));
        }
        self.default == AccessAction::Deny
            && self
                .rules
                .iter()
                .all(|rule| rule.action == AccessAction::Deny)
    }

    /// 构造默认拒绝全部请求的访问策略
    pub fn deny_all() -> Self {
        Self {
            name: Arc::default(),
            rules: Vec::new(),
            default: AccessAction::Deny,
            delegate: None,
        }
    }

    /// 一次编译安全组规则，规则校验失败时返回错误
    pub fn compile(config: &SecurityGroupInput) -> Result<Self> {
        ensure!(
            !config.name.trim().is_empty() && config.name.len() <= 120,
            "安全组名称无效"
        );
        ensure!(config.description.len() <= 360, "安全组描述过长");
        ensure!(config.rules.len() <= MAX_RULES, "每个安全组最多 128 条规则");
        let mut rules = Vec::with_capacity(config.rules.len());
        for (index, rule) in config.rules.iter().enumerate() {
            let compiled = CompiledRule::compile(index, rule)
                .with_context(|| format!("第 {} 条安全组规则无效", index + 1))?;
            if config.enabled && rule.enabled {
                rules.push(compiled);
            }
        }
        // 保留绑定的停用组及历史停用组均拒绝全部来源。
        if !config.enabled {
            return Ok(Self {
                name: config.name.as_str().into(),
                ..Self::deny_all()
            });
        }
        // 优先级数值较小的规则优先，同优先级按配置顺序生效。
        rules.sort_unstable_by_key(|rule| (rule.priority, rule.index));
        Ok(Self {
            name: config.name.as_str().into(),
            rules,
            default: config.default_action,
            delegate: None,
        })
    }

    /// 返回动作和首条命中规则在原配置中的索引，未知协议或端口仅匹配不限规则。
    pub fn decision_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> (AccessAction, Option<usize>) {
        self.inspect_for(ip, protocol, local_port).result()
    }

    /// 将规则来源和判定结果一起交给调用者，避免记录日志时读取已变更的策略。
    pub fn inspect_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> AccessDecision<'_> {
        self.inspect(&SourceLookup::new(ip), ip, protocol, local_port)
    }

    fn inspect(
        &self,
        source: &SourceLookup,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> AccessDecision<'_> {
        if let Some(delegate) = &self.delegate {
            return delegate.inspect_for(ip, protocol, local_port);
        }
        let rule = self
            .rules
            .iter()
            .find(|rule| rule.matches(source, protocol, local_port));
        AccessDecision {
            action: rule.map_or(self.default, |rule| rule.action),
            scope: "穿透业务",
            group: &self.name,
            rule,
        }
    }

    /// 仅匹配显式规则，不回退到安全组默认动作。
    pub fn match_rule_only(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> Option<(AccessAction, usize)> {
        let source = SourceLookup::new(ip);
        self.rules
            .iter()
            .find(|rule| rule.matches(&source, protocol, local_port))
            .map(|rule| (rule.action, rule.index))
    }

    /// 按来源、协议和本地端口求值，未匹配时使用安全组默认动作
    pub fn allows_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> bool {
        self.decision_for(ip, protocol, local_port).0 == AccessAction::Allow
    }
}

/// 连接准入时的不可变快照。配置索引从零开始，诊断展示从一开始。
pub struct AccessDecision<'a> {
    pub action: AccessAction,
    pub group: &'a str,
    pub scope: &'static str,
    rule: Option<&'a CompiledRule>,
}

impl AccessDecision<'_> {
    pub fn result(&self) -> (AccessAction, Option<usize>) {
        (self.action, self.rule.map(|rule| rule.index))
    }
}

impl fmt::Display for AccessDecision<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(rule) = self.rule else {
            return f.write_str("默认动作");
        };
        write!(
            f,
            "第{}条 优先级={} 来源={} 协议=",
            rule.index + 1,
            rule.priority,
            rule.source
        )?;
        match rule.protocol {
            Some(protocol) => write!(f, "{protocol:?}")?,
            None => f.write_str("全部")?,
        }
        match rule.ports {
            Some(ports) if ports.start == ports.end => write!(f, " 端口={}", ports.start),
            Some(ports) => write!(f, " 端口={}-{}", ports.start, ports.end),
            None => f.write_str(" 端口=全部"),
        }
    }
}
