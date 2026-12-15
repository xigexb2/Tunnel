//! 以原生驱动读取规则列，并在仓储边界解析持久化策略。

use super::{AlertRule, Result, RulePolicy, native_rows};

pub(in crate::notifications) struct AlertRuleRow {
    pub(super) id: String,
    owner: String,
    name: String,
    event_type: String,
    severity: String,
    resource: Option<String>,
    enabled: i64,
    fire_after_secs: i64,
    recover_after_secs: i64,
    mute_until: i64,
    revision: i64,
    policy_config: Option<String>,
}

native_rows!(AlertRuleRow {
    id: text,
    owner: text,
    name: text,
    event_type: text,
    severity: text,
    resource: text,
    enabled: integer,
    fire_after_secs: integer,
    recover_after_secs: integer,
    mute_until: integer,
    revision: integer,
    policy_config: text,
});

impl TryFrom<AlertRuleRow> for AlertRule {
    type Error = anyhow::Error;

    fn try_from(row: AlertRuleRow) -> Result<Self> {
        Ok(Self {
            id: row.id,
            owner: row.owner,
            name: row.name,
            event_type: row.event_type,
            severity: row.severity,
            resource: row.resource,
            resource_name: None,
            channel_ids: Vec::new(),
            enabled: row.enabled,
            fire_after_secs: row.fire_after_secs,
            recover_after_secs: row.recover_after_secs,
            mute_until: row.mute_until,
            revision: row.revision,
            policy: optional_policy(row.policy_config.as_deref())?,
        })
    }
}

pub(in crate::notifications) fn optional_policy(config: Option<&str>) -> Result<RulePolicy> {
    config.map_or_else(
        || Ok(RulePolicy::default()),
        |config| Ok(serde_json::from_str(config)?),
    )
}
