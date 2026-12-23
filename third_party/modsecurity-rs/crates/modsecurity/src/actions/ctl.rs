//! `ctl:` actions: settings changed, and rules or targets removed, for the
//! rest of one transaction (`ctl:ruleEngine=Off`,
//! `ctl:ruleRemoveTargetById=942100;ARGS:q`, ...).

use std::ops::RangeInclusive;

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::audit_log::{AuditLogStatus, Parts, PartsChange};
use crate::rule::Id;
use crate::rules_set::properties::{ParseXmlIntoArgs, RuleEngine, rule_engine_state_string};
use crate::transaction::BodyProcessor;
use crate::utils::string::split_str;

/// A `ctl:` action.
#[derive(Debug)]
pub struct Ctl {
    change: Change,
}

/// What a `ctl:` action changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    RuleEngine(RuleEngine),
    AuditEngine(AuditLogStatus),
    AuditLogParts(PartsChange, Parts),
    ParseXmlIntoArgs(ParseXmlIntoArgs),
    RequestBodyAccess(bool),
    RequestBodyProcessor(BodyProcessor),
    /// `forceRequestBodyVariable`: accepted, and does nothing.
    ForceRequestBodyVariable,
    /// `ruleRemoveById`: ids and ranges.
    RemoveById(Vec<RangeInclusive<Id>>),
    RemoveByTag(String),
    /// `ruleRemoveTargetById`: the rule and the target.
    RemoveTargetById(Id, String),
    /// `ruleRemoveTargetByTag`: the tag and the target.
    RemoveTargetByTag(String, String),
    /// `removeScoreById`: ids and ranges, separated by `;`.
    RemoveScoreById(Vec<RangeInclusive<Id>>),
}

/// The `ctl:` action whose option is `option` (`<name>=<value>`). `None`
/// when the name is not a `ctl` option or does not take the value; an
/// error when the value of a removal does not parse.
pub(crate) fn parse(option: &str) -> Option<Result<Ctl, String>> {
    let (name, value) = option.split_once('=')?;
    let is = |v: &str| value.eq_ignore_ascii_case(v);
    let choice = |choices: &[(&str, Change)]| choices.iter().find(|(v, _)| is(v)).map(|(_, c)| c.clone());
    let change = match name.to_ascii_lowercase().as_str() {
        "auditengine" => choice(&[
            ("on", Change::AuditEngine(AuditLogStatus::On)),
            ("off", Change::AuditEngine(AuditLogStatus::Off)),
            ("relevantonly", Change::AuditEngine(AuditLogStatus::RelevantOnly)),
        ])?,
        "auditlogparts" => match value.as_bytes() {
            // Only `+` adds; `|` is accepted and removes, as `-` does (see
            // PLAN.md).
            [sign @ (b'+' | b'|' | b'-'), letters @ ..]
                if !letters.is_empty() && letters.iter().all(|&c| Parts::is_letter(c)) =>
            {
                let change = if *sign == b'+' { PartsChange::Add } else { PartsChange::Remove };
                Change::AuditLogParts(change, Parts::from_letters(&value[1..]))
            }
            _ => return None,
        },
        "requestbodyprocessor" => choice(&[
            ("json", Change::RequestBodyProcessor(BodyProcessor::Json)),
            ("xml", Change::RequestBodyProcessor(BodyProcessor::Xml)),
            ("urlencoded", Change::RequestBodyProcessor(BodyProcessor::UrlEncoded)),
        ])?,
        "forcerequestbodyvariable" if is("on") || is("off") => Change::ForceRequestBodyVariable,
        "parsexmlintoargs" => choice(&[
            ("on", Change::ParseXmlIntoArgs(ParseXmlIntoArgs::On)),
            ("off", Change::ParseXmlIntoArgs(ParseXmlIntoArgs::Off)),
            ("onlyargs", Change::ParseXmlIntoArgs(ParseXmlIntoArgs::OnlyArgs)),
        ])?,
        "requestbodyaccess" => {
            choice(&[("on", Change::RequestBodyAccess(true)), ("off", Change::RequestBodyAccess(false))])?
        }
        "ruleengine" => choice(&[
            ("on", Change::RuleEngine(RuleEngine::Enabled)),
            ("off", Change::RuleEngine(RuleEngine::Disabled)),
            ("detectiononly", Change::RuleEngine(RuleEngine::DetectionOnly)),
        ])?,
        by @ ("ruleremovebyid"
        | "ruleremovebytag"
        | "ruleremovetargetbyid"
        | "ruleremovetargetbytag"
        | "removescorebyid")
            if !value.is_empty() && value.bytes().all(is_remove_rule_by) =>
        {
            let change = match by {
                "ruleremovebyid" => crate::rule::id::parse_list(value).map(Change::RemoveById),
                "ruleremovebytag" => Ok(Change::RemoveByTag(value.to_string())),
                // `;` separates ids, as in the ModSecurity fork that has
                // this action; ranges as in `ruleRemoveById`.
                "removescorebyid" => crate::rule::id::parse_list(&value.replace(';', " ")).map(Change::RemoveScoreById),
                "ruleremovetargetbyid" => rule_and_target(value, "ID").and_then(|(id, target)| {
                    crate::rule::id::parse(&id)
                        .map(|id| Change::RemoveTargetById(id, target))
                        .ok_or_else(|| format!("Not able to convert '{id}' into a number"))
                }),
                _ => rule_and_target(value, "TAG").map(|(tag, target)| Change::RemoveTargetByTag(tag, target)),
            };
            return Some(change.map(|change| Ctl { change }));
        }
        _ => return None,
    };
    Some(Ok(Ctl { change }))
}

/// Whether `c` may appear in the value of a `ctl:ruleRemoveById`,
/// `ctl:ruleRemoveByTag`, `ctl:ruleRemoveTargetById`,
/// `ctl:ruleRemoveTargetByTag` or `ctl:removeScoreById` action.
fn is_remove_rule_by(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_-.*/:;$@=()[]'".contains(&c)
}

/// `<rule>;<target>` of `ruleRemoveTarget*` (`what` is `ID` or `TAG`, for
/// the error); anything after a second `;` is ignored.
fn rule_and_target(value: &str, what: &str) -> Result<(String, String), String> {
    let mut parts = split_str(value, ';').into_iter();
    match (parts.next(), parts.next()) {
        (Some(rule), Some(target)) => Ok((rule, target_name(target))),
        _ => Err(format!("{value} is not a valid '{what};VARIABLE'")),
    }
}

/// The variable a `ctl:ruleRemoveTarget*` action names, as a rule's
/// targets read it: the variable under the name its values have (an
/// alias such as `STATUS_LINE` is `STATUS`), and a key in single quotes is
/// inside them (`ARGS:'a'` is `ARGS:a`).
fn target_name(target: String) -> String {
    let sep = target.find([':', '.']).unwrap_or(target.len());
    let (variable, rest) = target.split_at(sep);
    let variable = crate::variables::new_variable(variable, crate::variables::WrittenKey::None)
        .map_or_else(|_| variable.to_string(), |v| v.full_name().to_string());
    let rest = match rest.get(1..).and_then(|k| k.strip_prefix('\'')).and_then(|k| k.strip_suffix('\'')) {
        Some(key) if !key.is_empty() => format!("{}{key}", &rest[..1]),
        _ => rest.to_string(),
    };
    variable + &rest
}

impl Ctl {
    /// What the action changes.
    pub fn change(&self) -> &Change {
        &self.change
    }
}

impl Action for Ctl {
    fn name(&self) -> &'static str {
        "ctl"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        match &self.change {
            Change::RuleEngine(state) => crate::ms_dbg!(
                cx,
                8,
                "Setting SecRuleEngine to {} as requested by a ctl:ruleEngine action",
                rule_engine_state_string(Some(*state))
            ),
            Change::AuditEngine(status) => crate::ms_dbg!(
                cx,
                8,
                "Setting SecAuditEngine to {} as requested by a ctl:auditEngine action",
                *status as i32
            ),
            Change::ParseXmlIntoArgs(value) => crate::ms_dbg!(
                cx,
                8,
                "Setting SecParseXmlIntoArgs to {} as requested by a ctl:parseXmlIntoArgs action",
                value.name()
            ),
            _ => {}
        }
        cx.change(&self.change);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// The `ctl` action of `option`.
    fn ctl(option: &str) -> Ctl {
        match parse(option) {
            Some(Ok(c)) => c,
            _ => panic!("not a ctl action: {option}"),
        }
    }

    fn error(option: &str) -> String {
        match parse(option) {
            Some(Err(e)) => e,
            _ => panic!("no error for {option}"),
        }
    }

    fn run(options: &[&str], t: &mut Transaction<'_>) {
        let r = rule(vec![]);
        let mut rm = RuleMessage::new(&r);
        for option in options {
            ctl(option).evaluate(&mut ActionContext::new(t, &r, &mut rm));
        }
    }

    /// A target is named as a rule's targets name it: through an alias,
    /// or under the name its values have.
    #[test]
    fn a_target_is_named_as_rules_name_it() {
        let target = |t: &str| target_name(t.to_string());
        assert_eq!(target("ARGS:'a'"), "ARGS:a");
        assert_eq!(target("args:b"), "ARGS:b");
        assert_eq!(target("TX.score"), "TX.score");
        assert_eq!(target("STATUS_LINE"), target("STATUS"));
        assert_eq!(target("MULTIPART_SEMICOLON_MISSING"), target("MULTIPART_MISSING_SEMICOLON"));
        assert_eq!(target("UNIQUE_ID"), target("unique_id"));
        assert_eq!(target("NOT_A_VARIABLE:x"), "NOT_A_VARIABLE:x");
        // Before, a removal of `UNIQUE_ID` did not reach the values of
        // `UNIQUE_ID`, which have another name.
        let conf = |target: &str| {
            format!(
                "SecAction \"id:10,phase:1,pass,nolog,ctl:ruleRemoveTargetById=20;{target}\"\n\
                 SecRule UNIQUE_ID \"@rx .\" \"id:20,phase:1,deny,status:403\"\n"
            )
        };
        let status = |target: &str| {
            let mut rules = crate::rules_set::RulesBuilder::new();
            rules.load(&format!("SecRuleEngine On\n{}", conf(target))).unwrap();
            let rules = rules.build();
            let ms = ModSecurity::new();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_connection("10.0.0.7", 1234, "10.0.0.1", 80);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            t.intervention().map(|it| it.status)
        };
        assert_eq!(status("ARGS:a"), Some(403));
        assert_eq!(status("UNIQUE_ID"), None);
        assert_eq!(status("unique_id"), None);
    }

    #[test]
    fn settings() {
        let ms = ModSecurity::new();
        let rules = rules();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        run(&["ruleEngine=DetectionOnly"], &mut t);
        assert_eq!(t.ctl.rule_engine, Some(RuleEngine::DetectionOnly));
        assert!(has_log(&t, "Setting SecRuleEngine to DetectionOnly as requested by a ctl:ruleEngine action"));
        run(&["auditEngine=RelevantOnly"], &mut t);
        assert_eq!(t.ctl.audit_engine, Some(AuditLogStatus::RelevantOnly));
        assert!(has_log(&t, "Setting SecAuditEngine to 3 as requested by a ctl:auditEngine action"));
        run(&["parseXmlIntoArgs=OnlyArgs"], &mut t);
        assert_eq!(t.ctl.parse_xml_into_args, Some(ParseXmlIntoArgs::OnlyArgs));
        assert!(has_log(&t, "Setting SecParseXmlIntoArgs to OnlyArgs as requested by a ctl:parseXmlIntoArgs action"));
        run(&["requestBodyAccess=Off"], &mut t);
        assert_eq!(t.ctl.request_body_access, Some(false));
        run(&["requestBodyAccess=On"], &mut t);
        assert_eq!(t.ctl.request_body_access, Some(true));
        run(&["auditLogParts=+E", "auditLogParts=-HK"], &mut t);
        assert_eq!(
            t.ctl.audit_log_modifier,
            vec![(PartsChange::Add, Parts::E), (PartsChange::Remove, Parts::H | Parts::K)]
        );
        run(&["requestBodyProcessor=JSON"], &mut t);
        assert_eq!(t.body.chosen, Some(BodyProcessor::Json));
        assert_eq!(t.vars.reqbody_processor.value(), b"JSON");
        run(&["requestBodyProcessor=XML"], &mut t);
        assert_eq!(t.body.chosen, Some(BodyProcessor::Xml));
        run(&["requestBodyProcessor=URLENCODED"], &mut t);
        assert_eq!(t.body.from_content_type, Some(BodyProcessor::UrlEncoded));
        assert_eq!(t.vars.reqbody_processor.value(), b"URLENCODED");
    }

    #[test]
    fn options_that_are_not_ctl_actions() {
        for option in
            ["ruleEngine=Maybe", "auditLogParts=+", "auditLogParts=E", "requestBodyAccess=", "noSuch=On", "ruleEngine"]
        {
            assert!(parse(option).is_none(), "{option}");
        }
        assert_eq!(*ctl("forceRequestBodyVariable=On").change(), Change::ForceRequestBodyVariable);
    }

    #[test]
    fn invalid_removals() {
        assert_eq!(error("ruleRemoveById=a"), "Not a number or range: a");
        assert_eq!(error("ruleRemoveById=x-2"), "Not a number: x");
        assert_eq!(error("ruleRemoveById=1-y"), "Not a number: y");
        assert_eq!(error("ruleRemoveById=5-2"), "Invalid range: 5-2");
        assert_eq!(error("ruleRemoveTargetById=1"), "1 is not a valid 'ID;VARIABLE'");
        assert_eq!(error("ruleRemoveTargetById=a;ARGS"), "Not able to convert 'a' into a number");
        assert_eq!(error("ruleRemoveTargetByTag=t"), "t is not a valid 'TAG;VARIABLE'");
    }

    #[test]
    fn removals() {
        let ms = ModSecurity::new();
        let rules = rules();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        run(
            &[
                "ruleRemoveById=1",
                "ruleRemoveById=10-20",
                "ruleRemoveByTag=attack-sqli",
                "ruleRemoveTargetById=981260;ARGS:foo",
                "ruleRemoveTargetByTag=CRS;REQUEST_HEADERS:x",
            ],
            &mut t,
        );
        assert_eq!(t.ctl.rule_remove_by_id, vec![1..=1, 10..=20]);
        assert_eq!(t.ctl.rule_remove_by_tag, vec!["attack-sqli".to_string()]);
        assert_eq!(t.ctl.rule_remove_target_by_id, vec![(981260, "ARGS:foo".to_string())]);
        assert_eq!(t.ctl.rule_remove_target_by_tag, vec![("CRS".to_string(), "REQUEST_HEADERS:x".to_string())]);
    }
}
