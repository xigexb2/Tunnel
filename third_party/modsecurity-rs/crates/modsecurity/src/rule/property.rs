//! What an action says about its rule rather than what it does: `id`,
//! `phase`, `rev`, `ver`, `accuracy`, `maturity` and `chain` set a property
//! of the rule when it is built ([`Rule::new`]), and never run.
//! `SecDefaultAction` accepts `phase` alone of them, and
//! `SecRuleUpdateActionById` none.

use crate::phases::Phase;
use crate::rule::{Id, Rule};
use crate::utils::string::parse_digits;

/// A property of a rule, as an action sets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleProperty {
    /// `id:N`.
    Id(Id),
    /// `phase:N` (or `request`, `response`, `logging`).
    Phase(Phase),
    /// `rev:'...'`.
    Rev(String),
    /// `ver:'...'`.
    Ver(String),
    /// `accuracy:N`.
    Accuracy(u8),
    /// `maturity:N`.
    Maturity(u8),
    /// `chain`: the rule that comes next in the configuration continues
    /// this one.
    Chain,
}

impl RuleProperty {
    /// The name of the action that sets it.
    pub fn name(&self) -> &'static str {
        match self {
            RuleProperty::Id(_) => "id",
            RuleProperty::Phase(_) => "phase",
            RuleProperty::Rev(_) => "rev",
            RuleProperty::Ver(_) => "ver",
            RuleProperty::Accuracy(_) => "accuracy",
            RuleProperty::Maturity(_) => "maturity",
            RuleProperty::Chain => "chain",
        }
    }

    /// `id`: a decimal number, up to the largest unsigned 64 bit integer.
    pub fn id(payload: &str) -> Result<Self, String> {
        match crate::rule::id::parse(payload) {
            Some(id) => Ok(RuleProperty::Id(id)),
            None => Err(format!("The input \"{}\" does not seems to be a valid rule id.", payload)),
        }
    }

    /// `phase`: a phase number (0 to 5) or `request`, `response` or
    /// `logging`.
    pub fn phase(payload: &str) -> Result<Self, String> {
        let phase = match payload.to_ascii_lowercase().as_str() {
            "0" => Phase::Connection,
            "1" => Phase::RequestHeaders,
            "2" | "request" => Phase::RequestBody,
            "3" => Phase::ResponseHeaders,
            "4" | "response" => Phase::ResponseBody,
            "5" | "logging" => Phase::Logging,
            _ => return Err(format!("Unknown phase: {}", payload)),
        };
        Ok(RuleProperty::Phase(phase))
    }

    pub fn accuracy(payload: &str) -> Result<Self, String> {
        parse_digits(payload)
            .map(RuleProperty::Accuracy)
            .ok_or_else(|| format!("Accuracy: The input \"{}\" is not a number.", payload))
    }

    pub fn maturity(payload: &str) -> Result<Self, String> {
        parse_digits(payload)
            .map(RuleProperty::Maturity)
            .ok_or_else(|| format!("Maturity: The input \"{}\" is not a number.", payload))
    }

    /// Sets the property of `rule`; a later one replaces an earlier one.
    pub(super) fn apply(&self, rule: &mut Rule) {
        match self {
            RuleProperty::Id(id) => rule.rule_id = Some(*id),
            RuleProperty::Phase(phase) => rule.set_phase(*phase),
            RuleProperty::Rev(rev) => rule.metadata.rev.clone_from(rev),
            RuleProperty::Ver(ver) => rule.metadata.ver.clone_from(ver),
            RuleProperty::Accuracy(accuracy) => rule.metadata.accuracy = *accuracy,
            RuleProperty::Maturity(maturity) => rule.metadata.maturity = *maturity,
            RuleProperty::Chain => rule.chain.has_action = true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::seclang::RuleActions;
    use crate::rule::RuleKind;

    /// A `SecAction` with these properties.
    fn rule(properties: Vec<RuleProperty>) -> Rule {
        Rule::new(RuleActions { properties, ..Default::default() }, "test.conf", 1, RuleKind::SecAction)
    }

    fn id(p: &str) -> Result<Option<u64>, String> {
        let p = RuleProperty::id(p)?;
        Ok(rule(vec![p]).rule_id)
    }

    fn phase(p: &str) -> Result<Phase, String> {
        let p = RuleProperty::phase(p)?;
        Ok(rule(vec![p]).phase())
    }

    #[test]
    fn ids() {
        assert_eq!(id("1234"), Ok(Some(1234)));
        assert_eq!(id("0"), Ok(Some(0)));
        assert_eq!(id("007"), Ok(Some(7)));
        // Every 64 bit integer is itself (C++ reads the id as a floating
        // point number: this one is refused there, 9007199254740992 is not).
        assert_eq!(id("9007199254740993"), Ok(Some(9007199254740993)));
        assert_eq!(id("18446744073709551615"), Ok(Some(u64::MAX)));
        let err = |s: &str| Err(format!("The input \"{}\" does not seems to be a valid rule id.", s));
        for bad in ["18446744073709551616", "abc", "-1", "+1", "1.5", "1e3", " 1", ""] {
            assert_eq!(id(bad), err(bad), "{bad:?}");
        }
    }

    #[test]
    fn phases() {
        assert_eq!(phase("0"), Ok(Phase::Connection));
        assert_eq!(phase("1"), Ok(Phase::RequestHeaders));
        assert_eq!(phase("2"), Ok(Phase::RequestBody));
        assert_eq!(phase("3"), Ok(Phase::ResponseHeaders));
        assert_eq!(phase("4"), Ok(Phase::ResponseBody));
        assert_eq!(phase("5"), Ok(Phase::Logging));
        assert_eq!(phase("REQUEST"), Ok(Phase::RequestBody));
        assert_eq!(phase("response"), Ok(Phase::ResponseBody));
        assert_eq!(phase("logging"), Ok(Phase::Logging));
        assert_eq!([Phase::Connection, Phase::RequestHeaders, Phase::Logging].map(Phase::number), [0, 1, 5]);
        // Anything else is refused. (An unknown name used to be accepted:
        // the rule was in no phase and never ran. C++ does the same, and
        // crashes on a number beyond `int`.)
        for unknown in ["foo", "6", "02", "+2", "2 ", "2147483648", "18446744073709551618", ""] {
            assert_eq!(phase(unknown), Err(format!("Unknown phase: {unknown}")), "{unknown:?}");
        }
    }

    #[test]
    fn metadata_and_chain() {
        let r = rule(vec![
            RuleProperty::accuracy("8").unwrap(),
            RuleProperty::maturity("9").unwrap(),
            RuleProperty::Rev("2.1.3".to_string()),
            RuleProperty::Ver("CRS/3".to_string()),
            RuleProperty::Chain,
        ]);
        assert_eq!(r.metadata.accuracy, 8);
        assert_eq!(r.metadata.maturity, 9);
        assert_eq!(r.metadata.rev, "2.1.3");
        assert_eq!(r.metadata.ver, "CRS/3");
        assert!(r.chain.has_action);

        assert_eq!(RuleProperty::accuracy("x").unwrap_err(), "Accuracy: The input \"x\" is not a number.");
        assert_eq!(RuleProperty::maturity("").unwrap_err(), "Maturity: The input \"\" is not a number.");
    }

    /// A later property replaces an earlier one.
    #[test]
    fn the_last_one_counts() {
        let r = rule(vec![RuleProperty::id("1").unwrap(), RuleProperty::id("2").unwrap()]);
        assert_eq!(r.rule_id, Some(2));
        assert_eq!(RuleProperty::Chain.name(), "chain");
    }
}
