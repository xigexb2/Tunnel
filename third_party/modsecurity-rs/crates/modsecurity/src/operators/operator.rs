//! [`Operator`], the operator of a rule ([`RuleOperator`]), what a
//! matcher sees of the transaction ([`MatchContext`]), and [`instantiate`],
//! which builds an operator by name.

use std::borrow::Cow;

use modsecurity_native::regex::MatchError;
pub use modsecurity_operators::Param;
use modsecurity_operators::{
    Build, Context, EngineOperator, OperatorSpec, ResourceLookup, Resources, SecLangOperator, seclang_operator,
};

use crate::operators::inspect_file::InspectFile;
use crate::rule::Rule;
use crate::rule::message::RuleMessage;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;

/// What a matcher may do while it evaluates a value: read its parameter
/// for this transaction, record what it matched, and write to the debug
/// log. Matchers see the transaction only through this. (`@inspectFile`
/// is given the transaction.)
/// What it can do is [`Context`].
pub struct MatchContext<'c, 't, 'm> {
    t: &'c mut Transaction<'t>,
    rule: &'c Rule,
    rm: &'c mut RuleMessage<'m>,
    /// The operator's parameter with its macros, when it has one.
    param: Option<&'c RunTimeString>,
}

impl<'c, 't, 'm> MatchContext<'c, 't, 'm> {
    pub fn new(t: &'c mut Transaction<'t>, rule: &'c Rule, rm: &'c mut RuleMessage<'m>) -> Self {
        MatchContext { t, rule, rm, param: None }
    }

    /// The context of an operator whose parameter is `param`.
    pub fn with_param(self, param: Option<&'c RunTimeString>) -> Self {
        MatchContext { param, ..self }
    }
}

/// A SecRule operator (`@rx`, `@pm`, ...): one of the matchers of the
/// `modsecurity-operators` crate, which see the `MatchContext` through
/// that crate's `Context`, or `@inspectFile`, which needs the transaction
/// itself.
#[derive(Debug)]
pub enum Operator {
    Matcher(Box<dyn modsecurity_operators::Operator>),
    InspectFile(InspectFile),
    /// `@verifyChallenge`: a challenge token solved by the client of the
    /// transaction (see [`crate::challenge`]).
    VerifyChallenge,
}

impl Operator {
    /// The operator name shown in match messages and the debug log (e.g.
    /// `Rx`).
    pub fn name(&self) -> &'static str {
        match self {
            Operator::Matcher(op) => op.name(),
            Operator::InspectFile(_) => "InspectFile",
            Operator::VerifyChallenge => "VerifyChallenge",
        }
    }

    /// The parameter, for operators that take one.
    pub fn param(&self) -> Option<&Param> {
        match self {
            Operator::Matcher(op) => op.param(),
            Operator::InspectFile(op) => Some(op.param()),
            Operator::VerifyChallenge => None,
        }
    }

    /// Whether `input` matches (before the negation of `!@op`).
    pub fn evaluate(&self, cx: &mut MatchContext<'_, '_, '_>, input: &[u8]) -> bool {
        match self {
            Operator::Matcher(op) => op.evaluate(cx, input),
            _ => self.evaluate_in_engine(cx.t, input),
        }
    }

    /// [`Operator::evaluate`] for the operators of the engine. Not
    /// inlined: the rule loop, where `evaluate` is, then compiles as it
    /// does for the matchers alone (with these inlined, every request of
    /// the CRS ran about 0.6% more instructions).
    #[inline(never)]
    fn evaluate_in_engine(&self, t: &mut Transaction<'_>, input: &[u8]) -> bool {
        match self {
            Operator::Matcher(_) => unreachable!("a matcher is evaluated by `evaluate`"),
            Operator::InspectFile(op) => op.evaluate(t, input),
            Operator::VerifyChallenge => match crate::challenge::verify_for(t, input) {
                Ok(_) => true,
                Err(rejected) => {
                    crate::ms_dbg!(t, 4, "VerifyChallenge: {}", rejected.reason());
                    false
                }
            },
        }
    }

    /// The result of the rule's operator: [`Operator::evaluate`] with the
    /// negation of `!@op` applied (some matchers do not match on a failure
    /// even when negated).
    pub fn evaluate_negatable(&self, negated: bool, cx: &mut MatchContext<'_, '_, '_>, input: &[u8]) -> bool {
        match self {
            Operator::Matcher(op) => op.evaluate_negatable(negated, cx, input),
            _ => self.evaluate(cx, input) != negated,
        }
    }

    /// Whether the operator is known not to match a value of ASCII
    /// letters and digits only.
    pub fn never_matches_plain(&self) -> bool {
        match self {
            Operator::Matcher(op) => op.never_matches_plain(),
            Operator::InspectFile(_) | Operator::VerifyChallenge => false,
        }
    }

    /// The text logged for a match of `value` in the variable `key`;
    /// `param` is `RuleOperator::message_param` at the time of the match.
    pub fn resolve_match_message(&self, param: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
        match self {
            Operator::Matcher(op) => op.resolve_match_message(param, key, value),
            _ => {
                let from_request = self.param().is_some_and(Param::is_expanded_in_message);
                let param = modsecurity_operators::MessageParam { shown: param, from_request };
                modsecurity_operators::match_message(self.name(), param, key, value)
            }
        }
    }
}

/// The operator of a rule: the operator, its parameter with its macros,
/// and whether the rule negates it (`!@op`).
#[derive(Debug)]
pub struct RuleOperator {
    pub op: Operator,
    /// The parameter as written, for operators that take one.
    pub param: Option<RunTimeString>,
    negated: bool,
}

impl RuleOperator {
    /// The operator `op` of a rule, whose parameter is written `param`;
    /// `negated` for `!@op`.
    pub fn new(op: Operator, param: RunTimeString, negated: bool) -> Self {
        let param = op.param().is_some().then_some(param);
        RuleOperator { op, param, negated }
    }

    /// Whether the rule negates the operator (`!@op`).
    pub(crate) fn is_negated(&self) -> bool {
        self.negated
    }

    pub fn evaluate(&self, t: &mut Transaction<'_>, rule: &Rule, input: &[u8], rm: &mut RuleMessage<'_>) -> bool {
        let mark = rm.reference_mark();
        let mut cx = MatchContext::new(t, rule, rm).with_param(self.param.as_ref());
        let matched = self.op.evaluate_negatable(self.negated, &mut cx, input);
        if !matched {
            // What the operator found in a value the rule does not match
            // is not part of where the rule matched.
            rm.rewind_reference(mark);
        }
        matched
    }

    /// The result of the rule's operator for `input`, when the operator
    /// gives one alone (`modsecurity_operators::Operator::evaluate_alone`).
    /// Such an operator does not fail: negated, the result is the opposite.
    pub(crate) fn evaluate_alone(&self, input: &[u8]) -> Option<bool> {
        match &self.op {
            Operator::Matcher(op) => op.evaluate_alone(input).map(|matched| matched != self.negated),
            Operator::InspectFile(_) | Operator::VerifyChallenge => None,
        }
    }

    /// The parameter as the match message shows it: expanded for `t` (as a
    /// string of `rule`) or the literal, depending on the operator.
    pub fn message_param(&self, t: &Transaction<'_>, rule: &Rule) -> Cow<'_, [u8]> {
        match (self.op.param(), &self.param) {
            (Some(param), Some(string)) if param.is_expanded_in_message() => string.expand_in_rule(t, rule),
            (Some(param), _) => Cow::Borrowed(&param.literal),
            (None, _) => Cow::Borrowed(b""),
        }
    }
}

/// Builds the operator named `op` (case insensitive, without the `@`)
/// with a literal parameter, compiling or loading what the parameter
/// names; `file` is the configuration file of the rule. `None` when there
/// is no such operator, `Some(Err(message))` when it cannot be built.
pub fn instantiate(op: &str, param_str: &str, file: &str) -> Option<Result<Operator, String>> {
    if let Some(SecLangOperator::Supported(op)) = seclang_operator(op) {
        return Some(build(op, &RunTimeString::from_text(param_str), file));
    }
    // `noMatch`, of the unit suite.
    let built = modsecurity_operators::instantiate(op, Param::from_text(param_str), file, &EngineResources)?;
    Some(built.map(Operator::Matcher))
}

/// Builds the operator `op` of a rule of the configuration file `file`,
/// with the parameter `param`.
pub(crate) fn build(op: &OperatorSpec, param: &RunTimeString, file: &str) -> Result<Operator, String> {
    let param = Param::new(param.text().into_owned(), param.contains_macro());
    match op.build {
        Build::Operator(build) => build(param, file, &EngineResources).map(Operator::Matcher),
        Build::Engine(EngineOperator::InspectFile) => InspectFile::new(param, file).map(Operator::InspectFile),
        // Without a parameter (the parser refuses one).
        Build::Engine(EngineOperator::VerifyChallenge) => Ok(Operator::VerifyChallenge),
    }
}

/// How the matchers get files and URLs: the engine's resource lookup and
/// its HTTPS client.
struct EngineResources;

impl Resources for EngineResources {
    fn find(&self, resource: &str, config: &str) -> ResourceLookup {
        let lookup = crate::utils::system::find_resource(resource, config);
        ResourceLookup { path: lookup.path, looked_at: lookup.looked_at }
    }

    fn download(&self, url: &str) -> Result<Vec<u8>, String> {
        crate::utils::https_client::fetch(url, Default::default())
    }
}

impl crate::DebugSink for MatchContext<'_, '_, '_> {
    fn debug_enabled(&self, level: u8) -> bool {
        self.t.debug_enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        self.t.debug(level, message);
    }
}

impl MatchContext<'_, '_, '_> {
    /// Sets `MSC_PCRE_ERROR` and `TX.MSC_PCRE_ERROR`.
    fn set_pcre_error(&mut self) {
        let t = &mut *self.t;
        let off = t.vars.offset;
        t.vars.msc_pcre_error.set_flag(true, off);
        t.collections.tx.set(b"MSC_PCRE_ERROR", b"1");
        crate::ms_dbg!(t, 7, "Set TX.MSC_PCRE_ERROR to 1");
    }
}

impl Context for MatchContext<'_, '_, '_> {
    /// `param` with its macros expanded for this transaction, borrowed
    /// when it has none.
    fn param<'p>(&self, param: &'p Param) -> Cow<'p, [u8]> {
        match self.param {
            Some(string) if param.contains_macro() => Cow::Owned(string.expand_in_rule(self.t, self.rule).into_owned()),
            _ => Cow::Borrowed(&param.literal),
        }
    }

    /// Whether the rule has the `capture` action.
    fn captures(&self) -> bool {
        self.rule.has_capture()
    }

    /// Stores a captured value as `TX:<group>` (`TX:0` ... `TX:9`); for
    /// rules that capture ([`Self::captures`]).
    fn set_capture(&mut self, group: usize, value: &[u8]) {
        self.t.collections.tx.set(group.to_string().as_bytes(), value);
    }

    /// Records the position of a match in the input (`o<offset>,<length>`
    /// in the reference of the rule message).
    fn offset(&mut self, offset: usize, len: usize) {
        self.rm.push_match_offset(offset, len);
        if let Some(ranges) = &mut self.t.eval.match_ranges {
            ranges.push(offset..offset.saturating_add(len));
        }
    }

    fn geo_db(&self) -> Option<std::sync::Arc<modsecurity_operators::geo_lookup::GeoDb>> {
        self.t.rules.properties.settings.geo_db.clone()
    }

    fn asn_db(&self) -> Option<std::sync::Arc<modsecurity_operators::geo_lookup::GeoDb>> {
        self.t.rules.properties.settings.asn_db.clone()
    }

    fn set_geo(&mut self, name: &[u8], value: &[u8]) {
        self.t.vars.geo.set(name, value, 0);
    }

    /// `SecPcreMatchLimit` (`None` when not set, or 0: PCRE2's own).
    fn pcre_match_limit(&self) -> Option<std::num::NonZeroU32> {
        self.t.rules.properties.settings.pcre_match_limit.and_then(std::num::NonZeroU32::new)
    }

    /// Reports a regular expression that failed to compile: logs it and
    /// sets `MSC_PCRE_ERROR` and `TX.MSC_PCRE_ERROR`.
    fn regex_compile_error(&mut self, pattern: &str) {
        crate::ms_dbg!(self.t, 1, "Error with regular expression: \"{}\"", pattern);
        self.set_pcre_error();
    }

    /// Reports a failed regular expression search by `op_name`: sets
    /// `MSC_PCRE_ERROR` (and `MSC_PCRE_LIMITS_EXCEEDED` when the match
    /// limit was hit), in TX too, and logs the error.
    fn regex_search_error(&mut self, pattern: &str, error: MatchError, op_name: &str) {
        let match_limit = error == MatchError::MatchLimit;
        self.set_pcre_error();
        let t = &mut *self.t;
        let off = t.vars.offset;
        if match_limit {
            t.vars.msc_pcre_limits_exceeded.set_flag(true, off);
            t.collections.tx.set(b"MSC_PCRE_LIMITS_EXCEEDED", b"1");
            crate::ms_dbg!(t, 7, "Set TX.MSC_PCRE_LIMITS_EXCEEDED to 1");
        }
        crate::ms_dbg!(
            t,
            1,
            "{}: regex error '{}' for pattern '{}'",
            op_name,
            if match_limit { "MATCH_LIMIT" } else { "OTHER" },
            pattern
        );
    }

    /// `SecHttpBlKey` (empty when not set), for `@rbl`.
    fn httpbl_key(&self) -> &[u8] {
        self.t.rules.properties.settings.httpbl_key.as_deref().unwrap_or_default().as_bytes()
    }

    /// The document the XML request body processor parsed and whether it
    /// is well formed, for `@validateDTD` and
    /// `@validateSchema`; `None` without a document.
    fn xml_document(&self) -> Option<(&modsecurity_native::libxml2::Document, bool)> {
        self.t.body.xml.as_ref().and_then(|x| Some((x.document()?, x.well_formed())))
    }
}

/// Evaluating operators in tests, with a fresh transaction and an empty rule.
#[cfg(test)]
pub(crate) mod test_support {
    use super::Operator;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::rule::{Rule, RuleKind};
    use crate::rules_set::RulesBuilder;
    use crate::transaction::Transaction;

    /// `op` applied to `input` in a new transaction.
    pub fn eval(op: &Operator, input: &[u8]) -> bool {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        eval_in(op, &mut t, input)
    }

    /// `op` applied to `input` in `t`, for a rule without actions.
    pub fn eval_in(op: &Operator, t: &mut Transaction<'_>, input: &[u8]) -> bool {
        let rule = Rule::new(Default::default(), "", 0, RuleKind::SecAction);
        let mut rm = RuleMessage::new(&rule);
        op.evaluate(&mut super::MatchContext::new(t, &rule, &mut rm), input)
    }
}

#[cfg(test)]
mod tests {
    use crate::{ModSecurity, RulesBuilder, Transaction};

    /// The operators that verify a number search with `SecPcreMatchLimit`,
    /// and a search that hits it is reported as `@rx` reports it. (They
    /// searched without a limit.)
    #[test]
    fn the_verify_operators_have_the_match_limit() {
        let ms = ModSecurity::new();
        for operator in ["verifyCC", "verifySSN", "verifyCPF", "verifySVNR"] {
            let mut rules = RulesBuilder::new();
            rules
                .load(&format!(
                    "SecRuleEngine On\nSecPcreMatchLimit 2\n\
                     SecRule ARGS:v \"@{operator} (w+)+$\" \"id:1,phase:1,pass\"\n\
                     SecRule TX:MSC_PCRE_LIMITS_EXCEEDED \"@eq 1\" \"id:2,phase:1,deny,status:403\"\n"
                ))
                .unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/?v=wwwwwwwwwwwwwwwwwwwwwowwwwwwwwwww", b"GET", b"1.1");
            t.process_request_headers();
            assert_eq!(t.intervention().map(|it| it.status), Some(403), "{operator}");
        }
    }
}
