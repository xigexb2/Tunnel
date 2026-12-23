//! The actions by their SecLang names: what the configuration parsers
//! build from a name and a value.
//!
//! [`plain`] and [`with_value`] have the actions with a plain value (and
//! those without one), as SecLang writes it (`name:value`, the value in
//! quotes or not) and as it is (the rules in JSON). [`with_macros`] has the
//! ones whose value is a string with macros. `setvar` and `initcol` have a
//! form of their own and are built by the parsers.

use crate::actions::logging::Logging;
use crate::actions::rule_action::RuleAction;
use crate::actions::sanitize::Sanitize;
use crate::actions::set_identifier::{Identifier, SetIdentifier};
use crate::actions::transformation::{Transformation, TransformationKind};
use crate::actions::{self, ctl, disruptive};
use crate::rule::RuleProperty;
use crate::run_time_string::RunTimeString;

/// An action of a rule as the parser builds it: a property of the rule
/// (`id`, `phase`, ...), a transformation, or any other action.
#[derive(Debug)]
pub(crate) enum ParsedAction {
    Property(RuleProperty),
    Action(RuleAction),
    Transformation(Transformation),
}

#[cfg(test)]
impl ParsedAction {
    pub(crate) fn name(&self) -> &str {
        match self {
            ParsedAction::Property(p) => p.name(),
            ParsedAction::Action(a) => a.name(),
            ParsedAction::Transformation(t) => t.name(),
        }
    }
}

/// An action (not a transformation) as the parser builds it.
pub(crate) fn other(a: impl Into<RuleAction>) -> ParsedAction {
    ParsedAction::Action(a.into())
}

/// The actions of a rule, sorted: its properties, its run time actions
/// and its transformations.
#[derive(Debug, Default)]
pub struct RuleActions {
    pub properties: Vec<RuleProperty>,
    pub actions: Vec<RuleAction>,
    pub transformations: Vec<Transformation>,
}

/// Sorts the actions of a rule.
pub(crate) fn split_actions(list: Vec<ParsedAction>) -> RuleActions {
    let mut out = RuleActions::default();
    for i in list {
        match i {
            ParsedAction::Property(p) => out.properties.push(p),
            ParsedAction::Action(a) => out.actions.push(a),
            ParsedAction::Transformation(t) => out.transformations.push(t),
        }
    }
    out
}

/// What builds the action `name` from its value, when that value is a
/// string with macros (`msg`, `logdata`, `tag`, `setenv`, `setrsc`,
/// `setsid`, `setuid`, `expirevar`, `redirect`: the names of the grammar's
/// `macro_name`).
pub(crate) fn with_macros(name: &str) -> Option<fn(RunTimeString) -> RuleAction> {
    Some(match name.to_ascii_lowercase().as_str() {
        "expirevar" => |z| actions::expire_var::ExpireVar::new(z).into(),
        "logdata" => |z| RuleAction::LogData(actions::log_data::LogData::new(z)),
        "msg" => |z| RuleAction::Msg(actions::msg::Msg::new(z)),
        "redirect" => |z| disruptive::redirect::Redirect::new(z).into(),
        "setenv" => |z| actions::set_env::SetEnv::new(z).into(),
        "setrsc" => |z| SetIdentifier::new(Identifier::Resource, z).into(),
        "setsid" => |z| SetIdentifier::new(Identifier::Session, z).into(),
        "setuid" => |z| SetIdentifier::new(Identifier::User, z).into(),
        "tag" => |z| RuleAction::Tag(actions::tag::Tag::new(z)),
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Actions with a plain value
// ---------------------------------------------------------------------------

/// Why an action was not built.
enum Refused {
    /// There is no such action, or it does not take a value written this
    /// way (`deny:1`, `status:'403'`).
    Unexpected,
    /// The action read the value and refuses it: its message.
    Message(String),
}

impl From<String> for Refused {
    fn from(message: String) -> Self {
        Refused::Message(message)
    }
}

/// The value of an action: what follows the `:` of `name:value`, when
/// there is one.
#[derive(Clone, Copy)]
struct Value<'a> {
    text: Option<&'a str>,
    /// Whether `text` is as SecLang writes it. Each action then says how
    /// its value is written (in quotes, as a word, as a number), and the
    /// quotes are not part of the value. Otherwise `text` is the value.
    written: bool,
}

impl<'a> Value<'a> {
    /// The text of a value written in quotes (`'...'`).
    fn unquote(self) -> Option<&'a str> {
        match self.text {
            Some(v) if self.written => v.strip_prefix('\'')?.strip_suffix('\''),
            v => v,
        }
    }

    /// The value without its quotes, when it is written with them.
    fn unquoted(self) -> Option<&'a str> {
        self.unquote().or(self.text)
    }

    /// Some text, in quotes or not: the text.
    fn text(self) -> Result<&'a str, Refused> {
        self.unquoted().filter(|v| !v.is_empty()).ok_or(Refused::Unexpected)
    }

    /// Some text in quotes: the text.
    fn quoted(self) -> Result<&'a str, Refused> {
        self.unquote().filter(|v| !v.is_empty()).ok_or(Refused::Unexpected)
    }

    /// Some text that is not written in quotes.
    fn word(self) -> Result<&'a str, Refused> {
        self.text.filter(|v| !v.is_empty() && !(self.written && v.starts_with('\''))).ok_or(Refused::Unexpected)
    }

    /// A word, when there is a value.
    fn optional_word(self) -> Result<Option<&'a str>, Refused> {
        self.text.map(|_| self.word()).transpose()
    }

    /// A number, not in quotes.
    fn number(self) -> Result<&'a str, Refused> {
        self.text.filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).ok_or(Refused::Unexpected)
    }
}

/// The action `a`, which takes no value.
fn bare(value: Value<'_>, a: impl Into<RuleAction>) -> Result<ParsedAction, Refused> {
    match value.text {
        None => Ok(other(a)),
        Some(_) => Err(Refused::Unexpected),
    }
}

/// An action of ModSecurity v2 that takes no value and is not implemented.
fn unsupported(value: Value<'_>, name: &str) -> Result<ParsedAction, Refused> {
    match value.text {
        None => Err(Refused::Message(format!("Action: {} is not yet supported.", name))),
        Some(_) => Err(Refused::Unexpected),
    }
}

/// `t:NAME` or `t:lua:SCRIPT`; `text` is the whole action, the name the
/// transformation keeps.
fn transformation(value: Value<'_>, text: &str, config: &str) -> Result<Transformation, Refused> {
    let value = value.text.ok_or(Refused::Unexpected)?;
    match value.split_at_checked(4) {
        Some((lua, script)) if lua.eq_ignore_ascii_case("lua:") => {
            Ok(Transformation::lua_with_config(script, text, config)?)
        }
        _ => {
            let kind = TransformationKind::from_name(value).ok_or(Refused::Unexpected)?;
            Ok(Transformation::new(kind, text))
        }
    }
}

/// The action `name` (lower case) with `value`; `whole` is `name:value`.
/// Each action says how its value is written and reads it, once.
fn build(name: &str, value: Value<'_>, whole: &str, config: &str) -> Result<ParsedAction, Refused> {
    use ParsedAction::Property;
    Ok(match name {
        "accuracy" => Property(RuleProperty::accuracy(value.text()?)?),
        "allow" => other(disruptive::allow::Allow::new(value.optional_word()?)?),
        "append" => unsupported(value, "Append")?,
        "auditlog" => bare(value, Logging::AuditLog)?,
        "block" => bare(value, actions::block::Block)?,
        "capture" => bare(value, actions::capture::Capture)?,
        "challenge" => other(disruptive::challenge::Challenge::new(value.optional_word()?)?),
        "chain" if value.text.is_none() => Property(RuleProperty::Chain),
        "ctl" => other(ctl::parse(value.text.unwrap_or("")).ok_or(Refused::Unexpected)??),
        "deny" => bare(value, disruptive::deny::Deny)?,
        "deprecatevar" => unsupported(value, "DeprecateVar")?,
        "drop" => bare(value, disruptive::drop::Drop)?,
        "exec" => other(actions::exec::Exec::new_with_config(value.quoted().or_else(|_| value.word())?, config)?),
        "id" => Property(RuleProperty::id(value.text()?)?),
        "log" => bare(value, Logging::Log)?,
        "maturity" => Property(RuleProperty::maturity(value.text()?)?),
        "multimatch" => bare(value, actions::multi_match::MultiMatch)?,
        "noauditlog" => bare(value, Logging::NoAuditLog)?,
        "nolog" => bare(value, Logging::NoLog)?,
        "pass" => bare(value, disruptive::pass::Pass)?,
        "pause" => unsupported(value, "Pause")?,
        "phase" => Property(RuleProperty::phase(value.text()?)?),
        "prepend" => unsupported(value, "Prepend")?,
        "proxy" => unsupported(value, "Proxy")?,
        "rev" => match value.text()? {
            // What a SecLang action list cannot hold.
            rev if value.written && rev.contains([',', '\'']) => return Err(Refused::Unexpected),
            rev => Property(RuleProperty::Rev(rev.to_string())),
        },
        "sanitisearg" | "sanitizearg" => other(Sanitize::argument(value.text()?)),
        "sanitisematched" | "sanitizematched" => bare(value, Sanitize::matched())?,
        "sanitisematchedbytes" | "sanitizematchedbytes" => {
            let (keep_start, keep_end) = match value.unquoted() {
                None => (0, 0),
                Some(v) => actions::sanitize::keep_counts(v).ok_or(Refused::Unexpected)?,
            };
            other(Sanitize::matched_bytes(keep_start, keep_end))
        }
        "sanitiserequestheader" | "sanitizerequestheader" => other(Sanitize::request_header(value.text()?)),
        "sanitiseresponseheader" | "sanitizeresponseheader" => other(Sanitize::response_header(value.text()?)),
        "severity" => other(actions::severity::Severity::new(value.text()?)?),
        "skip" => other(actions::skip::Skip::new(value.number()?)?),
        "skipafter" => other(actions::skip_after::SkipAfter::new(value.word()?)),
        "status" => other(actions::status::Status::new(value.number()?)?),
        "t" => ParsedAction::Transformation(transformation(value, whole, config)?),
        "ver" => Property(RuleProperty::Ver(value.quoted()?.to_string())),
        "xmlns" => other(actions::xmlns::XmlNs::new(value.word()?)?),
        _ => return Err(Refused::Unexpected),
    })
}

/// An action other than `setvar`, `initcol` and the actions with macros:
/// `text` is the whole action as written (`name` or `name:value`). The
/// error is the message to report.
#[cfg(test)]
pub(crate) fn plain(name: &str, text: &str) -> Result<ParsedAction, String> {
    plain_with_config(name, text, "")
}

/// 按规则文件路径构建动作，使资源型动作可以解析相对文件。
pub(crate) fn plain_with_config(name: &str, text: &str, config: &str) -> Result<ParsedAction, String> {
    let value = Value { text: text.split_once(':').map(|(_, v)| v), written: true };
    built(build(&name.to_ascii_lowercase(), value, text, config), text)
}

/// The same action from its name and its value as it is, without the
/// quotes of SecLang (`ver` and `OWASP_CRS/4.8`, `status` and `403`,
/// `deny` and no value).
#[cfg(test)]
pub(crate) fn with_value(name: &str, value: Option<&str>) -> Result<ParsedAction, String> {
    with_value_with_config(name, value, "")
}

/// 构建 JSON 配置动作，并按其配置文件解析资源路径。
pub(crate) fn with_value_with_config(name: &str, value: Option<&str>, config: &str) -> Result<ParsedAction, String> {
    let whole = match value {
        Some(value) => format!("{name}:{value}"),
        None => name.to_string(),
    };
    built(build(&name.to_ascii_lowercase(), Value { text: value, written: false }, &whole, config), &whole)
}

/// What [`build`] gave for the action `whole`, or the message to report.
fn built(action: Result<ParsedAction, Refused>, whole: &str) -> Result<ParsedAction, String> {
    action.map_err(|refused| match refused {
        Refused::Unexpected => format!("Expecting an action, got: {whole}"),
        Refused::Message(message) => message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_an_action_takes() {
        let built = |name: &str, text: &str| plain(name, text).map(|a| a.name().to_string());
        let invalid = |text: &str| Err(format!("Expecting an action, got: {text}"));
        assert_eq!(built("deny", "deny"), Ok("deny".to_string()));
        assert_eq!(built("DENY", "DENY"), Ok("deny".to_string()));
        assert_eq!(built("skipafter", "skipafter:END"), Ok("skipAfter".to_string()));
        assert_eq!(built("sanitiseArg", "sanitiseArg:p"), Ok("sanitizeArg".to_string()));
        assert_eq!(built("deny", "deny:1"), invalid("deny:1"));
        assert_eq!(built("status", "status:403"), Ok("status".to_string()));
        assert_eq!(built("status", "status:'403'"), invalid("status:'403'"));
        assert_eq!(built("id", "id:'7'"), Ok("id".to_string()));
        assert_eq!(built("allow", "allow:Phase"), Ok("allow".to_string()));
        assert_eq!(built("allow", "allow:"), invalid("allow:"));
        assert_eq!(built("exec", "exec:"), invalid("exec:"));
        assert_eq!(built("sanitizeMatchedBytes", "sanitizeMatchedBytes:'1/2'"), Ok("sanitizeMatchedBytes".to_string()));
        assert_eq!(built("sanitizeMatchedBytes", "sanitizeMatchedBytes:1"), invalid("sanitizeMatchedBytes:1"));
        // A value written as the action takes it and that it refuses: the
        // action says why.
        let refused = |text: &str| plain(text.split(':').next().unwrap(), text).unwrap_err();
        assert_eq!(refused("allow:foo"), "Allow: if specified, the parameter must be: phase, request");
        assert_eq!(refused("phase:foo"), "Unknown phase: foo");
        assert_eq!(refused("phase:7"), "Unknown phase: 7");
        assert_eq!(refused("severity:'Foo'"), "Severity: The input \"foo\" is not a number.");
        assert_eq!(refused("id:abc"), "The input \"abc\" does not seems to be a valid rule id.");
        assert_eq!(refused("status:99999"), "Not a valid number: 99999");
        // A quote that is not closed is part of the value.
        assert_eq!(refused("accuracy:'5"), "Accuracy: The input \"'5\" is not a number.");
        assert_eq!(built("ver", "ver:1"), invalid("ver:1"));
        assert_eq!(built("rev", "rev:'a,b'"), invalid("rev:'a,b'"));
        assert_eq!(built("t", "t:lowercase"), Ok("t:lowercase".to_string()));
        assert_eq!(built("t", "t:nosuch"), invalid("t:nosuch"));
        assert_eq!(built("pause", "pause"), Err("Action: Pause is not yet supported.".to_string()));
        assert_eq!(built("pause", "pause:1"), invalid("pause:1"));
        assert_eq!(built("nosuch", "nosuch"), invalid("nosuch"));
        assert_eq!(built("ctl", "ctl:ruleEngine=Off"), Ok("ctl".to_string()));
        assert_eq!(built("ctl", "ctl:ruleEngine=Maybe"), invalid("ctl:ruleEngine=Maybe"));
        assert_eq!(built("ctl", "ctl:ruleEngine"), invalid("ctl:ruleEngine"));
        assert_eq!(built("ctl", "ctl:auditLogParts=+E"), Ok("ctl".to_string()));
        assert_eq!(built("ctl", "ctl:auditLogParts=E"), invalid("ctl:auditLogParts=E"));
    }
}
