//! `severity:N` or `severity:'CRITICAL'` — the severity of the rule match.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::utils::string::parse_digits;

#[derive(Debug)]
pub struct Severity {
    /// 0 (emergency) to 7 (debug).
    pub severity: u8,
}

impl Severity {
    /// The payload is a severity name or its number.
    pub fn new(payload: &str) -> Result<Self, String> {
        let a = payload.to_ascii_lowercase();
        let severity = match a.as_str() {
            "emergency" => 0,
            "alert" => 1,
            "critical" => 2,
            "error" => 3,
            "warning" => 4,
            "notice" => 5,
            "info" => 6,
            "debug" => 7,
            _ => parse_digits(&a).ok_or_else(|| format!("Severity: The input \"{}\" is not a number.", a))?,
        };
        Ok(Severity { severity })
    }
}

impl Action for Severity {
    fn name(&self) -> &'static str {
        "severity"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(
            cx,
            9,
            "This rule severity is: {} current transaction is: {}",
            self.severity,
            cx.highest_severity()
        );
        cx.set_severity(self.severity);
        cx.raise_highest_severity(self.severity);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    fn sev(p: &str) -> Result<u8, String> {
        Severity::new(p).map(|s| s.severity)
    }

    #[test]
    fn init() {
        assert_eq!(sev("CRITICAL"), Ok(2));
        assert_eq!(sev("Warning"), Ok(4));
        assert_eq!(sev("debug"), Ok(7));
        assert_eq!(sev("3"), Ok(3));
        assert_eq!(sev("Foo"), Err("Severity: The input \"foo\" is not a number.".to_string()));
    }

    #[test]
    fn evaluate() {
        let ms = ModSecurity::new();
        let rules = rules();
        let s = Severity::new("2").unwrap();
        let r = rule(vec![]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);
        assert_eq!((t.outcome.highest_severity, t.outcome.highest_severity_value()), (None, 255));
        s.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.severity, Some(2));
        assert_eq!(t.outcome.highest_severity, Some(2));
        assert!(has_log(&t, "This rule severity is: 2 current transaction is: 255"));
        let s5 = Severity::new("5").unwrap();
        s5.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.severity, Some(5));
        assert_eq!(t.outcome.highest_severity, Some(2));
    }
}
