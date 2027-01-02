//! WAF 日志只使用编译代次中的规则名称和编号，不复制消息、命中数据或请求字段。

use crate::{Decision, Engine, Limits, Session, WafMode, WafRule};
use anyhow::Result;
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub(crate) type Sources = BTreeMap<usize, String>;

/// 规则拼接顺序与引擎输入一致，使用每个片段的最后一行作为查找上界。
#[derive(Default)]
pub struct RuleSet {
    pub(crate) text: String,
    sources: Sources,
}

impl RuleSet {
    /// 单独校验策略时不需要关联规则库名称。
    pub fn unnamed(text: String) -> Self {
        Self {
            text,
            ..Self::default()
        }
    }

    /// 返回可安全复制到受信任 Endpoint 配置快照的规则文本。
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn append(&mut self, rule: &WafRule) {
        let last = self.sources.last_key_value().map_or(0, |(line, _)| *line)
            + rule.seclang.split('\n').count();
        let name = rule
            .name
            .chars()
            .filter(|ch| !ch.is_control())
            .take(80)
            .collect();
        self.sources.insert(last, name);
        self.text.push_str(&rule.seclang);
        self.text.push('\n');
    }

    /// 名称索引与引擎同时替换，避免规则更新后把旧事务记录到新规则名下。
    pub fn compile(self, mode: WafMode, limits: Limits, data_dir: Option<&Path>) -> Result<Engine> {
        let mut engine = match data_dir {
            Some(path) => Engine::new_with_data_dir(mode, limits, self.text, path)?,
            None => Engine::new(mode, limits, self.text)?,
        };
        engine.sources = Arc::new(self.sources);
        Ok(engine)
    }
}

impl Session<'_> {
    /// 事务消息跨阶段累积，只输出本阶段的匹配。截断时优先保留最终阻断规则。
    pub fn audit(&self, decision: &Decision, response: bool) -> (&'static str, String) {
        let blocked = matches!(decision, Decision::Block(_));
        let mut rules = String::new();
        for hit in self
            .transaction
            .rule_messages()
            .iter()
            .rev()
            .filter(|message| (message.phase_number() >= 3) == response)
            .take(super::MAX_FINDINGS)
        {
            if rules.len() >= 384 {
                rules.push('…');
                break;
            }
            if !rules.is_empty() {
                rules.push_str("、");
            }
            if let Some(id) = hit.rule_id() {
                rules.push_str(&id.to_string());
            } else {
                rules.push_str("未编号");
            }
            let (source, line) = hit.rule_location();
            if source == "tunnel-waf-policy.conf"
                && line > 0
                && let Some((_, name)) = self.sources.range(line..).next()
            {
                rules.push(' ');
                rules.push_str(name);
            }
        }
        let status = if blocked {
            "拦截"
        } else if rules.is_empty() {
            "放行"
        } else {
            "仅检测，放行"
        };
        (status, rules)
    }
}
