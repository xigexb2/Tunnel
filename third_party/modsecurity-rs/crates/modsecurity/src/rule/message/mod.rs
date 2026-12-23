//! The message of a rule that matched: what the engine reports about it.
//!
//! A [`RuleMessage`] is the event itself, as data: the rule, what it says
//! about the match (`msg`, `logdata`, `severity`, `tag`s), and what
//! matched. An embedder reads it from
//! [`Transaction::rule_messages`](crate::Transaction::rule_messages), or
//! receives it from the server log callback
//! ([`ServerLogFormat::RuleMessage`](crate::ServerLogFormat)).
//!
//! The logs are renderings of it: the error log line and the `H` part of
//! the native audit log (`text.rs`), and the `messages` of the JSON audit
//! log (`json.rs`). The request they mention (client, host, URI, unique
//! id) is taken from the transaction.
//!
//! While its rule is evaluated the message is also where the actions
//! write (`ActionContext`); it borrows the rule, which outlives every
//! transaction.

mod json;
mod text;

use std::borrow::Cow;
use std::io::Write;

use crate::operators::operator::Operator;
use crate::rule::Rule;
use crate::transaction::Transaction;
use crate::utils::string::limit_to;
use crate::variables::variable_origin::VariableOrigin;
use crate::variables::variable_value::VariableValue;

/// A match of a rule's operator: what the match message is made of. Most
/// matches are never logged, so the text is only built on demand.
#[derive(Debug, Clone)]
pub struct Matched<'r> {
    pub(crate) operator: &'r Operator,
    /// The operator's parameter as shown in the message, at match time.
    pub(crate) param: Cow<'r, [u8]>,
    /// The variable that matched (before transformations).
    pub(crate) value: VariableValue,
}

/// What the logs write in the place of request data when part H of the
/// audit log is encrypted: the match message, the reference, `logdata`,
/// the values of the macros of `msg`.
const MASK: &[u8] = b"[encrypted]";

/// [`MASK`], or nothing in the place of nothing.
fn mask_unless_empty(present: bool) -> Cow<'static, [u8]> {
    Cow::Borrowed(if present { MASK } else { b"" })
}

/// The request data of a message as a log shows it
/// ([`RuleMessage::shown`]).
struct Shown<'m> {
    /// `msg`, with its macros expanded.
    message: Cow<'m, [u8]>,
    /// The match message. Masked, it is all of it: besides the value it
    /// names the variable (`ARGS:name`: the name is the client's) and the
    /// operator's parameter, which can hold request data (its macros are
    /// expanded at match time) or give the value away (`@streq 1`).
    matched: Cow<'m, [u8]>,
    /// Where the match is. Masked, as its offsets and lengths tell where
    /// the matched values are in the request and how long they are.
    reference: Cow<'m, [u8]>,
    /// `logdata`, cut to [`DATA_SHOWN`] bytes: all of it is made of the
    /// request.
    data: Cow<'m, [u8]>,
}

/// The bytes of `logdata` the logs show (the rest is counted:
/// `(12 characters omitted)`).
const DATA_SHOWN: usize = 200;

/// The bytes of a reference the text logs show.
const REFERENCE_SHOWN: usize = 200;

/// The bytes of a reference a message keeps, and the JSON audit log shows:
/// the limit of the C++ library (its `MAX_REFERENCE_SIZE`), whose tests
/// read that much of it.
pub(crate) const REFERENCE_KEPT: usize = 1024;

/// Where a reference ended ([`RuleMessage::reference_mark`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReferenceMark {
    kept: usize,
    len: usize,
}

/// The number of decimal digits of `n`.
fn decimal_digits(n: usize) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

#[derive(Debug, Clone)]
pub struct RuleMessage<'r> {
    pub(crate) rule: &'r Rule,
    pub(crate) data: Vec<u8>,
    pub(crate) is_disruptive: bool,
    /// The last match of the rule's operator, if any (see
    /// [`RuleMessage::match_message`]).
    pub(crate) matched: Option<Matched<'r>>,
    pub(crate) message: Vec<u8>,
    /// Where in `message` the values of its macros are: what comes from
    /// the transaction. The text logs escape the quotes there, and an
    /// encrypted part H masks them.
    pub(crate) message_expanded: Vec<std::ops::Range<usize>>,
    /// Whether the message goes to the server log, when `log` or `nolog`
    /// said so: see [`RuleMessage::server_logged`].
    pub(crate) server_log: Option<bool>,
    /// Whether the message is kept for the audit log (`auditlog`,
    /// `noauditlog`, and `log` and `nolog`, which imply them): see
    /// [`RuleMessage::audit_logged`].
    pub(crate) audit_log: bool,
    /// The first [`REFERENCE_KEPT`] bytes of the reference (see
    /// [`RuleMessage::reference`]): all the logs show. A match can add to
    /// it for every byte of a value (`@validateByteRange`), so the rest is
    /// only counted.
    reference: Vec<u8>,
    /// The length of the whole reference.
    reference_len: usize,
    pub(crate) severity: Option<u8>,
    pub(crate) tags: Vec<Vec<u8>>,
}

impl<'r> RuleMessage<'r> {
    pub(crate) fn new(rule: &'r Rule) -> Self {
        RuleMessage {
            rule,
            data: Vec::new(),
            is_disruptive: false,
            matched: None,
            message: Vec::new(),
            message_expanded: Vec::new(),
            server_log: None,
            audit_log: true,
            reference: Vec::new(),
            reference_len: 0,
            severity: None,
            tags: Vec::new(),
        }
    }

    /// Empties the message for the next match of its rule. Which logs it
    /// goes to (`log`, `nolog`, `auditlog`, `noauditlog`) stays as the
    /// rule's actions set it.
    pub(crate) fn start_next_match(&mut self) {
        self.data.clear();
        self.is_disruptive = false;
        self.matched = None;
        self.message.clear();
        self.message_expanded.clear();
        self.reference.clear();
        self.reference_len = 0;
        self.severity = None;
        self.tags.clear();
    }

    /// The message that stands for the further matches of a `multiMatch`
    /// rule that has `limit` messages: it goes where they went, without
    /// what comes from a match (the data, the value matched, the
    /// reference, and the tags with a macro).
    pub(crate) fn further_matches_not_logged(&self, limit: usize) -> Self {
        let mut summary = self.clone();
        summary.start_next_match();
        summary.is_disruptive = self.is_disruptive;
        summary.severity = self.severity;
        summary.message = format!("Further matches of this rule are not logged ({limit} messages per rule).").into();
        let fixed = self.rule.actions.tags().filter(|tag| !tag.string.contains_macro());
        summary.tags = fixed.map(|tag| tag.string.text().into_owned()).collect();
        summary
    }

    /// The match message: `Matched "Operator ..." against variable ...`;
    /// empty when the operator did not match.
    pub fn match_message(&self) -> Vec<u8> {
        self.matched.as_ref().map_or_else(Vec::new, |m| {
            m.operator.resolve_match_message(&m.param, m.value.key_with_collection(), m.value.value())
        })
    }

    /// The request data of the message as a log shows it: with the values
    /// the `sanitize*` actions hide hidden, and the first `reference_shown`
    /// bytes of the reference; or `masked`, when part H of the audit log is
    /// encrypted (`SecAuditLogEncryptedParts`).
    fn shown(&self, t: &Transaction<'_>, masked: bool, reference_shown: usize) -> Shown<'_> {
        if masked {
            return Shown {
                message: Cow::Owned(t.logged_text(&self.masked_message()).into_owned()),
                matched: mask_unless_empty(self.matched.is_some()),
                reference: mask_unless_empty(!self.reference.is_empty()),
                data: mask_unless_empty(!self.data.is_empty()),
            };
        }
        // The values are hidden in the parts of the match message: the
        // message cuts them and escapes what is in them, and a short one
        // would hide letters of the message's own words.
        let matched = self.matched.as_ref().map_or_else(Vec::new, |m| {
            let param = t.logged_text(&m.param);
            let key = t.logged_text(m.value.key_with_collection());
            let value = t.logged_text(m.value.value());
            m.operator.resolve_match_message(&param, &key, &value)
        });
        Shown {
            message: t.logged_text(&self.message),
            matched: Cow::Owned(matched),
            reference: Cow::Owned(self.logged_reference(reference_shown)),
            data: Cow::Owned(limit_to(DATA_SHOWN, &t.logged_text(&self.data))),
        }
    }

    /// `msg` with the values of its macros masked.
    fn masked_message(&self) -> Vec<u8> {
        let mut masked = Vec::with_capacity(self.message.len());
        let mut at = 0;
        for range in &self.message_expanded {
            masked.extend_from_slice(&self.message[at..range.start]);
            masked.extend_from_slice(MASK);
            at = range.end;
        }
        masked.extend_from_slice(&self.message[at..]);
        masked
    }

    // --- the rule ---

    /// The `id` of the rule.
    pub fn rule_id(&self) -> Option<crate::rule::Id> {
        self.rule.id()
    }

    /// The file the rule was read from, and its line there.
    pub fn rule_location(&self) -> (&'r str, usize) {
        (self.rule.file_name(), self.rule.line_number())
    }

    /// The `rev` of the rule.
    pub fn rev(&self) -> &'r str {
        &self.rule.metadata().rev
    }

    /// The `ver` of the rule.
    pub fn ver(&self) -> &'r str {
        &self.rule.metadata().ver
    }

    /// The `maturity` of the rule.
    pub fn maturity(&self) -> u8 {
        self.rule.metadata().maturity
    }

    /// The `accuracy` of the rule.
    pub fn accuracy(&self) -> u8 {
        self.rule.metadata().accuracy
    }

    // --- what the rule says about the match ---

    /// The `msg` of the rule, with its macros expanded.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// The `logdata` of the rule, with its macros expanded.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The `severity` of the rule (0 to 7).
    pub fn severity(&self) -> Option<u8> {
        self.severity
    }

    /// The `tag`s of the rule, with their macros expanded.
    pub fn tags(&self) -> impl Iterator<Item = &[u8]> {
        self.tags.iter().map(Vec::as_slice)
    }

    /// Whether the rule interrupted the transaction (`deny`, `drop`,
    /// `redirect`): the message is then the log of the intervention.
    pub fn is_disruptive(&self) -> bool {
        self.is_disruptive
    }

    // --- where it is logged ---
    //
    // Two switches, both on for a rule that says nothing. `log` turns
    // both on and `nolog` both off; `auditlog` and `noauditlog` set the
    // second one only. The actions apply in the order they run, so
    // `log,noauditlog` is a message for the server log only and
    // `nolog,auditlog` one for the audit log only. A message with both
    // off is not reported at all.
    //
    // While no `log` or `nolog` ran (the rule's, its chain's, or the
    // `SecDefaultAction`'s), the server log follows the audit log's
    // switch: a rule with `noauditlog` alone is not logged anywhere. The
    // OWASP CRS regression suite needs exactly that, as it is run for
    // nginx (`tests/regression/nginx-overrides.yaml`, tests 980170-1 and
    // 980170-2: no log line for rule 980170, which has `noauditlog` and no
    // `log`).

    /// Whether the message goes to the server (error) log: to the server
    /// log callback, or for a rule that interrupts, in the log of the
    /// intervention.
    pub fn server_logged(&self) -> bool {
        self.server_log.unwrap_or(self.audit_log)
    }

    /// Whether the message is kept for the audit log: it is written in
    /// its part `H`, and with `SecAuditEngine RelevantOnly` it makes the
    /// transaction relevant.
    pub fn audit_logged(&self) -> bool {
        self.audit_log
    }

    // --- what matched ---

    /// The name of the operator that matched (`Rx`, `Pm`, ...); `None`
    /// for a rule without one (`SecAction`).
    pub fn operator(&self) -> Option<&'static str> {
        self.matched.as_ref().map(|m| m.operator.name())
    }

    /// The parameter of the operator, as the match message shows it.
    pub fn operator_parameter(&self) -> Option<&[u8]> {
        self.matched.as_ref().map(|m| &*m.param)
    }

    /// The variable that matched, with its collection
    /// (`ARGS:name`), and its value before the transformations.
    pub fn variable(&self) -> Option<(&[u8], &[u8])> {
        self.matched.as_ref().map(|m| (m.value.key_with_collection(), m.value.value()))
    }

    /// Where the match is in the request, as the logs write it
    /// (`o0,4v64,13t:lowercase`): `v<start>,<size>` is where the variable
    /// is in the request, `o<start>,<size>` where the match is in its
    /// value, and `t:<name>` each transformation applied before matching.
    /// Only its first [`REFERENCE_KEPT`] bytes are kept; see
    /// [`RuleMessage::reference_len`].
    pub fn reference(&self) -> &[u8] {
        &self.reference
    }

    /// The length of the whole reference, of which [`RuleMessage::reference`]
    /// has the start.
    pub fn reference_len(&self) -> usize {
        self.reference_len
    }

    /// Adds `piece` to the reference (kept while there is room).
    pub(crate) fn push_reference(&mut self, piece: &[u8]) {
        let room = REFERENCE_KEPT.saturating_sub(self.reference.len());
        self.reference.extend_from_slice(&piece[..piece.len().min(room)]);
        self.reference_len += piece.len();
    }

    /// Adds where a match is in the value, `o<offset>,<len>`.
    pub(crate) fn push_match_offset(&mut self, offset: usize, len: usize) {
        self.push_position('o', offset, len);
    }

    /// Adds where the matched value comes from in the request,
    /// `v<offset>,<len>`.
    pub(crate) fn push_origin(&mut self, origin: VariableOrigin) {
        self.push_position('v', origin.offset, origin.length);
    }

    /// Adds `<kind><offset>,<len>`: written while there is room, only
    /// counted after (a value can have a match at each of its bytes, and
    /// an origin for each argument of the request).
    fn push_position(&mut self, kind: char, offset: usize, len: usize) {
        if self.reference.len() < REFERENCE_KEPT {
            // Writing to a `Vec` cannot fail.
            let _ = write!(self.reference, "{kind}{offset},{len}");
            self.reference.truncate(REFERENCE_KEPT);
        }
        self.reference_len += 2 + decimal_digits(offset) + decimal_digits(len);
    }

    /// The reference as a log writes it: its first `shown` bytes
    /// ([`REFERENCE_SHOWN`] in the text logs, [`REFERENCE_KEPT`] in the
    /// JSON audit log), and how many more there are (`... (12 characters
    /// omitted)`).
    pub(crate) fn logged_reference(&self, shown: usize) -> Vec<u8> {
        let mut logged = self.reference[..self.reference.len().min(shown)].to_vec();
        if self.reference_len > shown {
            logged.extend_from_slice(format!(" ({} characters omitted)", self.reference_len - shown).as_bytes());
        }
        logged
    }

    /// Where the reference ends now, for [`RuleMessage::rewind_reference`].
    pub(crate) fn reference_mark(&self) -> ReferenceMark {
        ReferenceMark { kept: self.reference.len(), len: self.reference_len }
    }

    /// Takes back what was added to the reference since `mark`: the
    /// offsets of an operator that found something in a value the rule
    /// did not match (`!@validateByteRange`).
    pub(crate) fn rewind_reference(&mut self, mark: ReferenceMark) {
        self.reference.truncate(mark.kept);
        self.reference_len = mark.len;
    }

    /// The number of the rule's phase (`phase:2`).
    pub fn phase_number(&self) -> u8 {
        self.rule.phase().number()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::{ModSecurity, ServerLogEntry, ServerLogFormat};
    use crate::rules_set::RulesBuilder;
    use crate::transaction::Transaction;
    use std::sync::{Arc, Mutex};

    /// Runs a request that the rule `actions` matches; returns what the
    /// server log callback received in `format`, and the log of the
    /// intervention.
    fn logged(format: ServerLogFormat, actions: &str) -> (Vec<String>, Option<String>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut ms = ModSecurity::new();
        let sink = seen.clone();
        ms.set_server_log_cb(
            format,
            Box::new(move |_, entry| {
                let line = match entry {
                    ServerLogEntry::Text(text) => format!("text: {text}"),
                    ServerLogEntry::RuleMessage(rm, t) => {
                        format!("message {}: {} | {}", rm.rule_id().unwrap(), rm.log(t, None), rm.error_log(t),)
                    }
                };
                sink.lock().unwrap().push(line);
            }),
        );
        let mut rules = RulesBuilder::new();
        rules.load(&format!("SecRuleEngine On\nSecRule ARGS \"@streq x\" \"id:7,phase:1,{actions}\"\n")).unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("192.0.2.1", 1, "127.0.0.1", 80);
        t.process_uri(b"/?a=x", b"GET", b"1.1");
        t.process_request_headers();
        let intervention = t.intervention().map(|it| it.log);
        drop(t);
        let lines = seen.lock().unwrap().clone();
        (lines, intervention)
    }

    #[test]
    fn the_formats_of_the_server_log() {
        // Messages that do not disrupt go to the server log.
        let (text, _) = logged(ServerLogFormat::Text, "pass,log");
        assert_eq!(text.len(), 1);
        assert!(text[0].starts_with("text: ModSecurity: Warning. Matched "), "{text:?}");
        let (message, _) = logged(ServerLogFormat::RuleMessage, "pass,log");
        assert_eq!(message.len(), 1);
        let parts: Vec<&str> = message[0].split(" | ").collect();
        assert!(parts[0].starts_with("message 7: ModSecurity: Warning. Matched "), "{message:?}");
        // The error log line is that line after the client and before the tail.
        let line = parts[0].strip_prefix("message 7: ").unwrap();
        assert!(parts[1].starts_with(&format!("[client 192.0.2.1] {line} [hostname ")), "{message:?}");

        // A disruptive message is the log of the intervention: the client
        // part, and the status in place of the `%d` left without a code.
        let (lines, intervention) = logged(ServerLogFormat::Text, "deny,status:403,log");
        assert!(lines.is_empty());
        let intervention = intervention.unwrap();
        assert!(
            intervention.starts_with("[client 192.0.2.1] ModSecurity: Access denied with code 403 (phase 1). "),
            "{intervention}"
        );

        // A `%d` of the rule's message (or of the request, through a macro)
        // is text: only the status part of the line has the status code.
        let (_, intervention) = logged(ServerLogFormat::Text, "deny,status:403,log,msg:'100%d sure, %{ARGS.a} %d'");
        let intervention = intervention.unwrap();
        assert!(
            intervention.starts_with("[client 192.0.2.1] ModSecurity: Access denied with code 403 (phase 1). "),
            "{intervention}"
        );
        assert!(intervention.contains("[msg \"100%d sure, x %d\"]"), "{intervention}");
    }

    /// What a rule with `actions` that matches gives: the lines of the
    /// server log, the log of the intervention, and the audit log
    /// (`RelevantOnly`, part `H`; empty when the transaction was not
    /// relevant).
    fn two_logs(name: &str, actions: &str) -> (Vec<String>, Option<String>, String) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut ms = ModSecurity::new();
        let sink = seen.clone();
        ms.set_server_log_cb(
            ServerLogFormat::Text,
            Box::new(move |_, entry| {
                if let ServerLogEntry::Text(text) = entry {
                    sink.lock().unwrap().push(text.to_string());
                }
            }),
        );
        let file = std::env::temp_dir().join(format!("modsec-rs-two-logs-{}-{name}.log", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\nSecAuditEngine RelevantOnly\nSecAuditLogRelevantStatus ^5\n\
                 SecAuditLogParts AHZ\nSecAuditLogType Serial\nSecAuditLog {}\n{actions}\n",
                file.display()
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("192.0.2.1", 1, "127.0.0.1", 80);
        t.process_uri(b"/?a=x", b"GET", b"1.1");
        t.process_request_headers();
        let intervention = t.intervention().map(|it| it.log);
        t.process_request_body();
        t.process_response_headers(200, "HTTP 1.1");
        t.process_response_body();
        t.process_logging();
        drop(t);
        drop(rules);
        let audit = std::fs::read_to_string(&file).unwrap();
        let _ = std::fs::remove_file(&file);
        let lines = seen.lock().unwrap().clone();
        (lines, intervention, audit)
    }

    /// `log`, `nolog`, `auditlog` and `noauditlog` are two switches: the
    /// server log, and the audit log (`log` and `nolog` set both, the
    /// other two the second one, in the order written). A rule that
    /// interrupts with `nolog` hands out an intervention with an empty
    /// log. (One flag served both: `log,noauditlog` wrote nothing to the
    /// server log, and `nolog,noauditlog` still logged a deny;
    /// owasp-modsecurity/ModSecurity#3180, #2698.)
    #[test]
    fn the_server_log_and_the_audit_log_are_two_switches() {
        let rule = |actions: &str| format!("SecRule ARGS \"@streq x\" \"id:7,phase:1,{actions}\"");
        let warning = "ModSecurity: Warning. Matched ";
        // (actions, in the server log, in the audit log)
        for (n, (actions, server, audit)) in [
            ("pass", true, true),
            ("pass,log", true, true),
            ("pass,nolog", false, false),
            ("pass,log,noauditlog", true, false),
            // Without a `log`, the server log follows the audit log.
            ("pass,noauditlog", false, false),
            ("pass,auditlog", true, true),
            ("pass,noauditlog,auditlog", true, true),
            ("pass,nolog,auditlog", false, true),
            ("pass,auditlog,nolog", false, false),
            ("pass,noauditlog,log", true, true),
            ("pass,nolog,noauditlog", false, false),
        ]
        .into_iter()
        .enumerate()
        {
            let (lines, intervention, audit_log) = two_logs(&format!("pass{n}"), &rule(actions));
            assert_eq!(intervention, None, "{actions}");
            assert_eq!(lines.len(), usize::from(server), "{actions}: {lines:?}");
            assert!(lines.iter().all(|l| l.contains(warning) && l.contains("[id \"7\"]")), "{actions}: {lines:?}");
            // Kept for the audit log: the transaction is relevant, and
            // the message is in part H.
            assert_eq!(audit_log.contains(warning), audit, "{actions}: {audit_log}");
            assert_eq!(audit_log.is_empty(), !audit, "{actions}: {audit_log}");
        }

        let denied = "ModSecurity: Access denied with code ";
        for (n, (actions, server, audit)) in [
            ("deny,status:403", true, true),
            ("deny,status:403,log,noauditlog", true, false),
            ("deny,status:403,nolog", false, false),
            ("nolog,deny,status:403", false, false),
            ("deny,status:403,nolog,noauditlog", false, false),
            ("deny,status:403,nolog,auditlog", false, true),
        ]
        .into_iter()
        .enumerate()
        {
            let (lines, intervention, audit_log) = two_logs(&format!("deny{n}"), &rule(actions));
            assert!(lines.is_empty(), "{actions}: {lines:?}");
            let intervention = intervention.expect(actions);
            if server {
                assert!(
                    intervention.starts_with(&format!("[client 192.0.2.1] {denied}403 (phase 1). ")),
                    "{intervention}"
                );
            } else {
                assert_eq!(intervention, "", "{actions}");
            }
            assert_eq!(audit_log.contains(denied), audit, "{actions}: {audit_log}");
            assert_eq!(audit_log.is_empty(), !audit, "{actions}: {audit_log}");
        }

        // A message that is not for the audit log is not written there
        // when another rule makes the transaction relevant.
        let two = format!("{}\nSecRule ARGS \"@streq x\" \"id:8,phase:1,pass,log\"", rule("pass,log,noauditlog"));
        let (lines, _, audit_log) = two_logs("two", &two);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(audit_log.contains("[id \"8\"]") && !audit_log.contains("[id \"7\"]"), "{audit_log}");

        // The rules of a chain write to one message, the first rule last.
        let chain = "SecRule ARGS \"@streq x\" \"id:7,phase:1,deny,status:403,nolog,chain\"\n\
                     SecRule ARGS \"@streq x\" \"log\"";
        assert_eq!(two_logs("chain", chain), (Vec::new(), Some(String::new()), String::new()));

        // A `SecAction` as well.
        let (lines, intervention, audit_log) =
            two_logs("action", "SecAction \"id:7,phase:1,deny,status:403,nolog,msg:'m'\"");
        assert_eq!((lines, intervention, audit_log), (Vec::new(), Some(String::new()), String::new()));
        let (lines, _, audit_log) = two_logs("action-log", "SecAction \"id:7,phase:1,pass,log,noauditlog,msg:'m'\"");
        assert_eq!((lines.len(), audit_log), (1, String::new()));

        // The `log` of `SecDefaultAction` counts.
        let default = format!("SecDefaultAction \"phase:1,log,auditlog,pass\"\n{}", rule("pass,noauditlog"));
        let (lines, _, audit_log) = two_logs("default", &default);
        assert_eq!((lines.len(), audit_log), (1, String::new()));
    }

    /// A match read as data, without parsing a log line: from the
    /// transaction (every message, the disruptive one too) and from the
    /// server log callback.
    #[test]
    fn a_message_as_data() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut ms = ModSecurity::new();
        let sink = seen.clone();
        ms.set_server_log_cb(
            ServerLogFormat::RuleMessage,
            Box::new(move |_, entry| {
                if let ServerLogEntry::RuleMessage(rm, _) = entry {
                    sink.lock().unwrap().push((rm.rule_id(), rm.message().to_vec(), rm.severity()));
                }
            }),
        );
        let mut rules = RulesBuilder::new();
        rules
            .load_with_ref(
                "SecRuleEngine On\n\
                 SecRule ARGS:q \"@contains select\" \"id:10,phase:1,pass,log,t:lowercase,rev:'3',ver:'v1',maturity:8,\\\n\
                 accuracy:9,msg:'SQL in %{MATCHED_VAR_NAME}',logdata:'%{MATCHED_VAR}',severity:2,tag:'attack-sqli',tag:'app'\"\n\
                 SecRule ARGS:q \"@rx (?i)union\" \"id:11,phase:1,deny,status:403,msg:'blocked'\"\n",
                "events.conf",
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/?q=SELECT+1+UNION", b"GET", b"1.1");
        t.process_request_headers();

        let messages = t.rule_messages();
        assert_eq!(messages.len(), 2);
        let warning = &messages[0];
        assert_eq!((warning.rule_id(), warning.is_disruptive()), (Some(10), false));
        assert_eq!(warning.rule_location().0, "events.conf");
        assert_eq!((warning.rev(), warning.ver(), warning.maturity(), warning.accuracy()), ("3", "v1", 8, 9));
        assert_eq!(warning.message(), b"SQL in ARGS:q");
        assert_eq!(warning.data(), b"select 1 union");
        assert_eq!(warning.severity(), Some(2));
        assert_eq!(warning.tags().collect::<Vec<_>>(), [&b"attack-sqli"[..], b"app"]);
        assert_eq!(warning.operator(), Some("Contains"));
        assert_eq!(warning.operator_parameter(), Some(&b"select"[..]));
        // The variable as it was sent, before `t:lowercase`.
        assert_eq!(warning.variable(), Some((&b"ARGS:q"[..], &b"SELECT 1 UNION"[..])));
        assert!(warning.reference().starts_with(b"o0,6v"), "{:?}", String::from_utf8_lossy(warning.reference()));

        let denial = &messages[1];
        assert_eq!((denial.rule_id(), denial.is_disruptive(), denial.message()), (Some(11), true, &b"blocked"[..]));
        assert_eq!(denial.severity(), None);
        assert_eq!(denial.operator(), Some("Rx"));
        // Its log line has the status code given, or none.
        let line = |code| denial.log(&t, code);
        assert!(line(Some(403)).starts_with("ModSecurity: Access denied with code 403 (phase 1). Matched "));
        assert!(line(None).starts_with("ModSecurity: Access denied (phase 1). Matched "), "{}", line(None));

        // The callback gets the messages that do not interrupt.
        assert_eq!(*seen.lock().unwrap(), [(Some(10), b"SQL in ARGS:q".to_vec(), Some(2))]);
    }

    /// A `multiMatch` rule keeps 100 messages and one that says the rest
    /// are not logged; the rules of a chain count together; the actions
    /// run for every match.
    #[test]
    fn the_messages_of_a_multi_match_rule_are_bounded() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,log,multiMatch,t:none,severity:3,logdata:'%{MATCHED_VAR}',\\\n\
                 tag:'fixed',tag:'of-%{MATCHED_VAR_NAME}',setvar:tx.n=+1\"\n\
                 SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,pass,log,chain\"\n\
                 SecRule ARGS \"@rx x\" \"multiMatch,t:none\"\n\
                 SecRule TX:n \"@eq 150\" \"id:3,phase:1,pass,log,msg:'all counted'\"\n",
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let uri: String = (0..150).map(|i| format!("a{i}=x&")).collect();
        t.process_uri(format!("/?{uri}").as_bytes(), b"GET", b"1.1");
        t.process_request_headers();

        let messages = t.rule_messages();
        let of = |id| messages.iter().filter(|m| m.rule_id() == Some(id)).collect::<Vec<_>>();
        let (first, chain) = (of(1), of(2));
        // The chain also has the message of its end.
        assert_eq!((first.len(), chain.len(), of(3).len()), (101, 102, 1));
        let (last_match, summary) = (first[99], first[100]);
        assert_eq!(last_match.data(), b"x");
        assert_eq!(last_match.tags().collect::<Vec<_>>(), [&b"fixed"[..], b"of-ARGS:a99"]);
        assert_eq!(summary.message(), b"Further matches of this rule are not logged (100 messages per rule).");
        assert_eq!((summary.data(), summary.variable(), summary.reference()), (&b""[..], None, &b""[..]));
        assert_eq!(summary.tags().collect::<Vec<_>>(), [&b"fixed"[..]]);
        assert_eq!((summary.severity(), summary.server_logged()), (Some(3), true));
        assert_eq!(chain[100].message(), summary.message());
    }

    /// A rule without an id or a severity has none (`None`), and 0 is an
    /// id and a severity like the others; the logs write 0 for none. (0
    /// used to mean "no id": `id:0` was refused with "Rules must have an
    /// ID", and a severity of 0, EMERGENCY, could not be told from none.)
    #[test]
    fn no_id_and_no_severity_are_not_zero() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecAction \"phase:1,pass,log,msg:'no id'\"\n\
                 SecRule RULE:id \"@streq 0\" \"id:0,phase:1,pass,log,severity:0,msg:'zero'\"\n\
                 SecRule ARGS \"@rx x\" \"id:2,phase:1,deny,status:403\"\n",
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/?a=x", b"GET", b"1.1");
        t.process_request_headers();
        assert_eq!(t.intervention().map(|it| it.status), Some(403));

        let messages = t.rule_messages();
        let summary: Vec<_> = messages.iter().map(|m| (m.rule_id(), m.severity(), m.message().to_vec())).collect();
        assert_eq!(
            summary,
            [(None, None, b"no id".to_vec()), (Some(0), Some(0), b"zero".to_vec()), (Some(2), None, Vec::new())]
        );
        for m in &messages[..2] {
            let line = m.log(&t, None);
            assert!(line.contains(" [id \"0\"] ") && line.contains(" [severity \"0\"] "), "{line}");
        }

        // A rule removed by id 0 is the rule with id 0, not the chained
        // rules (which have no id).
        let chain = |remove: &str| {
            let conf = format!(
                "SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById={remove}\"\n\
                 SecRule ARGS \"@rx x\" \"id:3,phase:1,deny,status:403,chain\"\n\
                 \x20 SecRule ARGS \"@rx never\" \"t:none\"\n"
            );
            crate::test_support::status_of(&conf, "/?a=x")
        };
        assert_eq!(chain("0"), None);
        assert_eq!(chain("0-2"), None);
    }

    /// A quote from the request cannot close a field of the log line:
    /// `msg`, the host name, the uri, the transaction id, and the variable
    /// and value of the match message write each `"` as `\x22`, in the
    /// text logs and in the JSON audit log. Backslashes are as they came:
    /// the format of 3.0.18. The message the other outputs read is the
    /// value as it came. (A URI `/a"] [id "1` added a field.)
    #[test]
    fn a_quote_from_the_request_does_not_close_a_field() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecRule REQUEST_URI \"@contains /a\" \"id:7,phase:1,pass,msg:'seen \\\"%{REQUEST_URI}\\\" in %{REQUEST_HEADERS.Host}'\"\n",
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::with_id(&ms, &rules, "id\"] [id \"3", None);
        t.process_connection("192.0.2.1", 1, "127.0.0.1", 80);
        t.set_request_host_name("h\"] [id \"2");
        t.process_uri(b"/a\"]%20[id%20\"1\\", b"GET", b"1.1");
        t.add_request_header(b"Host", b"x\"y");
        t.process_request_headers();
        let rm = &t.rule_messages()[0];
        let line = rm.error_log(&t);
        assert!(line.contains(r#"[msg "seen \\x22/a\x22] [id \x221\\\x22 in x\x22y"]"#), "{line}");
        assert!(line.contains(r#"[hostname "h\x22] [id \x222"]"#), "{line}");
        assert!(line.contains(r#"[uri "/a\x22] [id \x221\"]"#), "{line}");
        assert_eq!(line.matches(r#"[unique_id "id\x22] [id \x223"]"#).count(), 2, "{line}");
        let matched = r#"against variable `REQUEST_URI' (Value: `/a\x22] [id \x221\' )"#;
        assert!(line.contains(matched), "{line}");
        assert_eq!(line.matches("[id \"").count(), 1, "{line}");
        assert_eq!(rm.message(), br#"seen \"/a"] [id "1\\" in x"y"#);
        // The JSON audit log has the same match message.
        assert!(String::from_utf8_lossy(&rm.match_message()).contains(matched));
    }

    /// The reference keeps its first 200 bytes and counts the rest: the
    /// logs write what they wrote of the whole one (`limit_to(200, ..)`),
    /// on generated sequences of pieces and match offsets.
    #[test]
    fn the_reference_is_cut_as_the_logs_cut_it() {
        use rand::{Rng, SeedableRng};
        let rule = crate::rule::Rule::new(Default::default(), "", 0, crate::rule::RuleKind::SecAction);
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        for _ in 0..2000 {
            let mut rm = RuleMessage::new(&rule);
            let mut whole = Vec::new();
            for _ in 0..rng.random_range(0..300) {
                if rng.random_bool(0.5) {
                    let (offset, len) = (rng.random_range(0..2_000_000), rng.random_range(0..20_000));
                    rm.push_match_offset(offset, len);
                    whole.extend_from_slice(format!("o{offset},{len}").as_bytes());
                } else {
                    let piece: Vec<u8> = (0..rng.random_range(0..40)).map(|_| rng.random_range(b'a'..=b'z')).collect();
                    rm.push_reference(&piece);
                    whole.extend_from_slice(&piece);
                }
            }
            assert_eq!(rm.reference_len(), whole.len());
            assert_eq!(rm.reference(), &whole[..whole.len().min(REFERENCE_KEPT)]);
            for shown in [REFERENCE_SHOWN, REFERENCE_KEPT] {
                assert_eq!(rm.logged_reference(shown), crate::utils::string::limit_to(shown, &whole));
            }
        }
    }

    /// A value a rule matches at every byte (`@validateByteRange`) does not
    /// make its message as long as itself: the reference keeps 1024 bytes
    /// and counts the rest, the error log shows 200 of them and says how
    /// many it omits, and the JSON audit log cuts `reference` at 1024 bytes
    /// and `data` at 200. (The reference grew by `o<offset>,1` for each byte, and the
    /// JSON audit log wrote it and `logdata` whole.)
    #[test]
    fn a_long_match_makes_a_short_message() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\nSecAuditEngine On\nSecAuditLogFormat JSON\n\
                 SecRule ARGS \"@validateByteRange 48-57\" \"id:1,phase:1,pass,log,logdata:'%{MATCHED_VAR}'\"\n",
            )
            .unwrap();
        let value = "x".repeat(300_000);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(format!("/?a={value}").as_bytes(), b"GET", b"1.1");
        t.process_request_headers();
        let rm = &t.rule_messages()[0];
        // o0,1o1,1 ... o299999,1, then the variable's place.
        let offsets: usize = (0..300_000).map(|i: usize| 3 + i.to_string().len()).sum();
        assert_eq!(rm.reference().len(), REFERENCE_KEPT);
        assert!(rm.reference_len() > offsets, "{}", rm.reference_len());
        let omitted = format!("({} characters omitted)", rm.reference_len() - REFERENCE_SHOWN);
        let line = rm.error_log(&t);
        assert!(line.contains("[ref \"o0,1o1,1o2,1") && line.contains(&omitted), "{line}");

        let json = String::from_utf8(crate::audit_log::format::json(&t, crate::audit_log::Parts::H)).unwrap();
        // The messages (the request's own line, which has the value, is
        // before them).
        let json = &json[json.find("\"messages\"").unwrap()..];
        assert!(json.len() < 4000, "{} bytes: {json}", json.len());
        let omitted = format!("({} characters omitted)", rm.reference_len() - REFERENCE_KEPT);
        assert!(json.contains(&omitted), "{json}");
        assert!(
            json.contains(&format!("\"data\":\"{} ({} characters omitted)\"", "x".repeat(200), 300_000 - 200)),
            "{json}"
        );
    }
}
