//! A transaction: one HTTP request and its response, fed by the connector
//! phase by phase and inspected by the rules.
//!
//! A `Transaction` borrows its `ModSecurity` instance and `Rules` for its
//! whole life (`'a`): whoever creates the transaction keeps both alive
//! for as long as it exists. The rule messages it accumulates borrow the
//! rules for the same lifetime.
//!
//! Its state is grouped by what it is for:
//!
//! - `http` ([`HttpData`]): the request and response as the connector
//!   reported them (addresses, URI, bodies, status);
//! - `vars` ([`TransactionVariables`], declared in `variables::table`), `collections` and
//!   `variable_envs`: the variables rules inspect (`ARGS` is
//!   `t.vars.args`);
//! - `body` ([`BodyProcessing`]): the request body processors' state;
//! - `ctl` ([`CtlOverrides`]): the settings rules changed with `ctl:`;
//! - `eval` ([`EvalState`], see `crate::eval`): where rule evaluation is (skips, the
//!   `SecMarker` being skipped to, `allow`, chains, captures);
//! - `outcome` ([`Outcome`]): the intervention and the messages for the
//!   logs.
//!
//! The steps a connector drives are in `request.rs` (connection, URI,
//! headers, body) and `response.rs` (status, headers, body), the argument
//! parsing in `arguments.rs`, the request body processors in `body.rs` and
//! the `ctl:` changes in `ctl.rs`. This file has the state, creating a
//! transaction, running a phase, the body buffers both directions share,
//! the logging phase and the intervention.

mod arguments;
mod body;
mod ctl;
mod request;
mod response;
mod sanitize;

pub(crate) use ctl::CtlOverrides;
pub(crate) use sanitize::{Extent, Place, Sanitize};
use std::any::Any;
use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::collection::collections::Collections;
use crate::eval::EvalState;
use crate::instance::ModSecurity;
use crate::intervention::{Intervention, InterventionLog, PendingIntervention};
use crate::phases::Phase;
use crate::rule::message::RuleMessage;
use crate::rules_set::Rules;
use crate::rules_set::properties::{BodyLimitAction, RuleEngine};
pub use crate::variables::table::TransactionVariables;
use modsecurity_body::multipart::TmpFile;
use modsecurity_body::xml::Xml;
use sha2::{Digest, Sha256};

/// What parses a request body: the `Content-Type` header says it
/// (multipart or URL-encoded), or a rule does with
/// `ctl:requestBodyProcessor` (JSON, XML or URL-encoded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyProcessor {
    /// `application/x-www-form-urlencoded`.
    UrlEncoded,
    /// `multipart/form-data`.
    Multipart,
    Json,
    Xml,
}

impl BodyProcessor {
    /// The processor of the bodies with this `Content-Type`, whatever its
    /// parameters. JSON and XML have none here: a rule chooses theirs.
    fn from_content_type(value: &[u8]) -> Option<Self> {
        let is = |ty: &[u8]| value.get(..ty.len()).is_some_and(|start| start.eq_ignore_ascii_case(ty));
        if is(b"multipart/form-data") {
            Some(BodyProcessor::Multipart)
        } else if is(b"application/x-www-form-urlencoded") {
            Some(BodyProcessor::UrlEncoded)
        } else {
            None
        }
    }

    /// The name in `REQBODY_PROCESSOR`.
    pub fn name(self) -> &'static str {
        match self {
            BodyProcessor::UrlEncoded => "URLENCODED",
            BodyProcessor::Multipart => "MULTIPART",
            BodyProcessor::Json => "JSON",
            BodyProcessor::Xml => "XML",
        }
    }
}

/// Which body a piece is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyDirection {
    Request,
    Response,
}

/// `SecRequestBodyLimit` when it is not set: 128 MB, as ModSecurity v2
/// and libmodsecurity from 3.0.18.
const REQUEST_BODY_DEFAULT_LIMIT: u64 = 134_217_728;

/// `SecResponseBodyLimit` when it is not set: 512 KB, as ModSecurity v2
/// and libmodsecurity from 3.0.18.
const RESPONSE_BODY_DEFAULT_LIMIT: u64 = 524_288;

/// The HTTP exchange as the connector reported it, and what is derived
/// from it directly (decoded URIs, the bodies, the status code).
pub(crate) struct HttpData {
    pub(crate) client_ip_address: String,
    pub(crate) client_port: u16,
    pub(crate) server_ip_address: String,
    pub(crate) server_port: u16,
    pub(crate) request_host_name: String,
    /// The HTTP version: 1.1, 2.0, ...
    pub(crate) http_version: String,
    /// The raw URI that was requested.
    pub(crate) uri: Vec<u8>,
    /// The decoded path of the URI, as `REQUEST_FILENAME` has it.
    pub(crate) uri_no_query_string_decoded: Vec<u8>,
    pub(crate) request_body: Vec<u8>,
    pub(crate) response_body: Vec<u8>,
    /// Combined size of all arguments (`ARGS_COMBINED_SIZE`).
    pub(crate) args_combined_size: usize,
    /// The status of the response: 200 until the response headers (or
    /// `update_status_code`) give it.
    pub(crate) http_code_returned: u16,
}

/// Whether the rules were given the request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Given {
    /// The request body phase has not run (and never does, for a request
    /// that ends before it: a body past its limit, for one).
    NotYet,
    /// The phase ran with the body, parsed when it has a processor.
    Yes,
    /// The phase ran without it (`SecRequestBodyAccess Off`).
    No,
}

/// Request body processing: the body's type, the processor chosen for it
/// and the processors' state.
pub(crate) struct BodyProcessing {
    /// The processor of the `Content-Type` (`None`: a type without one).
    /// `ctl:requestBodyProcessor=URLENCODED` replaces it.
    pub(crate) from_content_type: Option<BodyProcessor>,
    /// The JSON or XML processor a rule chose with
    /// `ctl:requestBodyProcessor`, which comes first.
    pub(crate) chosen: Option<BodyProcessor>,
    pub(crate) xml: Option<Xml>,
    pub(crate) upload_files: Vec<TmpFile>,
    /// How the request body was parsed (`None`: it was not).
    pub(crate) parsed: Option<sanitize::ParsedBody>,
    /// Whether the rules of the request body phase were given the body.
    pub(crate) given_to_rules: Given,
    /// Whether the request body went past its limit.
    pub(crate) request_over_limit: bool,
    /// Whether the response body went past its limit.
    pub(crate) response_over_limit: bool,
}

/// What the rules decided and reported: the intervention, the messages
/// for the logs, the highest severity.
pub(crate) struct Outcome<'a> {
    /// Messages saved by `log`/`msg`/... for the audit log.
    pub(crate) rule_messages: Vec<RuleMessage<'a>>,
    /// The pending disruptive action, handed out by
    /// [`Transaction::intervention`].
    pub(crate) intervention: PendingIntervention,
    /// Sticky flag set the first time a disruptive intervention is consumed
    /// through [`Transaction::intervention`].
    pub(crate) is_interrupted: bool,
    /// The highest severity (the lowest number) of the rules that matched
    /// so far, set by the `severity` action; see [`Outcome::highest_severity_value`].
    pub(crate) highest_severity: Option<u8>,
    /// What the `sanitize*` actions hide in the audit log.
    pub(crate) sanitize: Sanitize,
    /// The ids of the rules whose scores were not set
    /// (`SecRemoveScoreById`, `...ByTag`, `ctl:removeScoreById`): the
    /// `score_removals` of the JSON audit log.
    pub(crate) removed_scores: std::collections::BTreeSet<crate::rule::Id>,
}

impl Outcome<'_> {
    /// `HIGHEST_SEVERITY`: 255, above every severity (0 to 7), until a
    /// rule with a severity matched.
    pub(crate) fn highest_severity_value(&self) -> u8 {
        self.highest_severity.unwrap_or(u8::MAX)
    }
}

pub struct Transaction<'a> {
    pub(crate) ms: &'a ModSecurity,
    pub(crate) rules: &'a Rules,
    /// The unique ID of the transaction (`UNIQUE_ID`).
    pub(crate) id: String,
    /// Creation time, in seconds since the epoch.
    pub(crate) time_stamp: i64,
    /// When it was created, on the monotonic clock: `DURATION` counts
    /// from here.
    pub(crate) created: std::time::Instant,
    pub(crate) http: HttpData,
    pub(crate) vars: TransactionVariables,
    pub(crate) collections: Collections<'a>,
    /// Environment variables set by `setenv`.
    pub(crate) variable_envs: BTreeMap<Vec<u8>, Vec<u8>>,
    pub(crate) body: BodyProcessing,
    pub(crate) ctl: CtlOverrides,
    pub(crate) eval: EvalState<'a>,
    pub(crate) outcome: Outcome<'a>,
    /// What the `challenge` action found out about the client.
    pub(crate) challenge: crate::challenge::ChallengeState,
    pub(crate) log_cb_data: Option<Box<dyn Any + Send>>,
}

/// The id of a transaction: the one given, or one made of the time in
/// seconds and random digits (`UNIQUE_ID` is digits and one `.`, as the
/// C++ library's). Eighteen digits after the point: the name of an entry
/// of the concurrent audit log is made of the id, and two transactions of
/// one second with one id would write to one file.
fn transaction_id(id: Option<&str>, timestamp: i64) -> String {
    match id {
        Some(id) => id.to_string(),
        None => {
            let mut rng = rand::rng();
            let before = rand::Rng::random_range(&mut rng, 0..100u32);
            let after = rand::Rng::random_range(&mut rng, 0..1_000_000_000_000_000_000u64);
            format!("{timestamp}{before}.{after:018}")
        }
    }
}

impl<'a> Transaction<'a> {
    /// A transaction with a generated unique id. `log_cb_data` is handed
    /// to the server log callback.
    pub fn new(ms: &'a ModSecurity, rules: &'a Rules, log_cb_data: Option<Box<dyn Any + Send>>) -> Self {
        Self::with_optional_id(ms, rules, None, log_cb_data)
    }

    /// The id of the transaction as a part of a file name (an entry of the
    /// audit log, an uploaded file). An id can come from the client
    /// (nginx: `modsecurity_transaction_id "$http_x_request_id"`): one of
    /// letters, digits, `.`, `_` and `-` that is not long is the name; of
    /// any other, the bytes that are not those become `_`, and the start
    /// of its SHA-256 follows, which tells it from the other ids that
    /// give the same name.
    pub(crate) fn id_in_file_name(&self) -> Cow<'_, str> {
        /// The longest id in a file name: a name has 255 bytes, and the
        /// time comes before the id.
        const LONGEST: usize = 96;
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-');
        let id = &self.id;
        if !id.is_empty() && id.len() <= LONGEST && id.bytes().all(plain) {
            return Cow::Borrowed(id);
        }
        let mut name: String =
            id.bytes().take(LONGEST).map(|byte| if plain(byte) { char::from(byte) } else { '_' }).collect();
        name.push('-');
        for byte in &Sha256::digest(id.as_bytes())[..8] {
            name += &format!("{byte:02x}");
        }
        Cow::Owned(name)
    }

    /// A transaction with the unique id `id`.
    pub fn with_id(ms: &'a ModSecurity, rules: &'a Rules, id: &str, log_cb_data: Option<Box<dyn Any + Send>>) -> Self {
        Self::with_optional_id(ms, rules, Some(id), log_cb_data)
    }

    fn with_optional_id(
        ms: &'a ModSecurity,
        rules: &'a Rules,
        id: Option<&str>,
        log_cb_data: Option<Box<dyn Any + Send>>,
    ) -> Self {
        let timestamp = crate::utils::system::now();
        if let Some(dir) = &rules.properties.settings.data_directory {
            crate::collection::use_data_dir(dir);
        }
        let mut t = Transaction {
            ms,
            rules,
            id: transaction_id(id, timestamp),
            time_stamp: timestamp,
            created: std::time::Instant::now(),
            http: HttpData {
                client_ip_address: String::new(),
                client_port: 0,
                server_ip_address: String::new(),
                server_port: 0,
                request_host_name: String::new(),
                http_version: String::new(),
                uri: Vec::new(),
                uri_no_query_string_decoded: Vec::new(),
                request_body: Vec::new(),
                response_body: Vec::new(),
                args_combined_size: 0,
                http_code_returned: 200,
            },
            vars: TransactionVariables::new(),
            collections: Collections::new(
                |collection| ms.collection(collection),
                rules.properties.collection_timeout(),
            ),
            variable_envs: BTreeMap::new(),
            body: BodyProcessing {
                from_content_type: None,
                chosen: None,
                xml: None,
                upload_files: Vec::new(),
                parsed: None,
                given_to_rules: Given::NotYet,
                request_over_limit: false,
                response_over_limit: false,
            },
            ctl: CtlOverrides::new(rules),
            eval: EvalState::default(),
            challenge: Default::default(),
            outcome: Outcome {
                rule_messages: Vec::new(),
                intervention: PendingIntervention::default(),
                is_interrupted: false,
                highest_severity: None,
                sanitize: Sanitize::default(),
                removed_scores: std::collections::BTreeSet::new(),
            },
            log_cb_data,
        };
        t.vars.url_encoded_error.set_flag(false, 0);
        t.vars.msc_pcre_error.set_flag(false, 0);
        t.vars.msc_pcre_limits_exceeded.set_flag(false, 0);
        crate::ms_dbg!(&t, 4, "Initializing transaction");
        t
    }

    /// Runs the rules of `phase`.
    fn evaluate_phase(&mut self, phase: Phase) {
        crate::eval::run_phase(self.rules, phase, self);
    }

    /// The body of the request or of the response as kept so far.
    fn body_mut(&mut self, direction: BodyDirection) -> &mut Vec<u8> {
        match direction {
            BodyDirection::Request => &mut self.http.request_body,
            BodyDirection::Response => &mut self.http.response_body,
        }
    }

    /// `SecRequestBodyLimit` or `SecResponseBodyLimit` in bytes, 0 for no
    /// limit. A limit that is not set is the default of ModSecurity v2
    /// ([`REQUEST_BODY_DEFAULT_LIMIT`], [`RESPONSE_BODY_DEFAULT_LIMIT`]):
    /// a configuration that says nothing does not keep a body of any size
    /// in memory.
    pub(crate) fn body_limit(&self, direction: BodyDirection) -> u64 {
        let settings = &self.rules.properties.settings;
        match direction {
            BodyDirection::Request => settings.request_body_limit.unwrap_or(REQUEST_BODY_DEFAULT_LIMIT),
            BodyDirection::Response => settings.response_body_limit.unwrap_or(RESPONSE_BODY_DEFAULT_LIMIT),
        }
    }

    /// Records that a body is over its limit, for the rules
    /// (`INBOUND_DATA_ERROR`, `OUTBOUND_DATA_ERROR`) and for the server.
    fn set_body_over_limit(&mut self, direction: BodyDirection) {
        let off = self.vars.offset;
        match direction {
            BodyDirection::Request => {
                self.vars.inbound_data_error.set_flag(true, off);
                self.body.request_over_limit = true;
            }
            BodyDirection::Response => {
                self.vars.outbound_data_error.set_flag(true, off);
                self.body.response_over_limit = true;
            }
        }
    }

    /// Adds `buf` to a body. Past the body's limit ([`Self::body_limit`]),
    /// `INBOUND_DATA_ERROR` (`OUTBOUND_DATA_ERROR`) is 1 and the limit
    /// action decides:
    ///
    /// - `ProcessPartial`: the body is kept up to the limit; returns
    ///   `false`.
    /// - `Reject`, and no action set (the default of ModSecurity v2): with
    ///   the rule engine `On`, the transaction is interrupted with a 403.
    ///   Otherwise the body is kept up to the limit, so that rules that
    ///   only detect see what `On` would reject.
    fn append_body(&mut self, direction: BodyDirection, buf: &[u8]) -> bool {
        let settings = &self.rules.properties.settings;
        let (action, kind) = match direction {
            BodyDirection::Request => (settings.request_body_limit_action, "Request"),
            BodyDirection::Response => (settings.response_body_limit_action, "Response"),
        };
        let limit = usize::try_from(self.body_limit(direction)).unwrap_or(usize::MAX);
        let current_size = self.body_mut(direction).len();
        if limit == 0 || current_size + buf.len() <= limit {
            self.body_mut(direction).extend_from_slice(buf);
            return true;
        }

        self.set_body_over_limit(direction);
        crate::ms_dbg!(self, 5, "{} body is bigger than the maximum expected.", kind);
        let keep_up_to_limit = |t: &mut Self| {
            let n = limit.saturating_sub(current_size).min(buf.len());
            t.body_mut(direction).extend_from_slice(&buf[..n]);
        };
        match action.unwrap_or(BodyLimitAction::Reject) {
            BodyLimitAction::ProcessPartial => {
                keep_up_to_limit(self);
                crate::ms_dbg!(self, 5, "{} body limit is marked to process partial", kind);
                false
            }
            BodyLimitAction::Reject => {
                crate::ms_dbg!(self, 5, "{} body limit is marked to reject the request", kind);
                if self.rule_engine() == RuleEngine::Enabled {
                    let log = match direction {
                        BodyDirection::Request => "Request body limit is marked to reject the request",
                        BodyDirection::Response => "Response body limit is marked to reject the request",
                    };
                    self.outcome.intervention.disrupt(403, None, InterventionLog::Text(log));
                } else {
                    crate::ms_dbg!(self, 5, "Not rejecting the request as the engine is not Enabled");
                    keep_up_to_limit(self);
                }
                true
            }
        }
    }

    /// The messages of the rules that matched so far, in order.
    pub fn rule_messages(&self) -> &[RuleMessage<'a>] {
        &self.outcome.rule_messages
    }

    /// Phase 5: runs the logging rules, then writes the audit log entry
    /// if the transaction is relevant.
    pub fn process_logging(&mut self) {
        crate::ms_dbg!(self, 4, "Starting phase LOGGING. (SecRules 5)");

        if !self.phase_runs() {
            return;
        }

        self.evaluate_phase(Phase::Logging);

        let audit = &self.rules.properties.audit_log;
        let mut parts = audit.parts();
        crate::ms_dbg!(self, 8, "Checking if this request is suitable to be saved as an audit log.");

        if !self.ctl.audit_log_modifier.is_empty() {
            crate::ms_dbg!(self, 4, "There was an audit log modifier for this transaction.");
            crate::ms_dbg!(self, 7, "AuditLog parts before modification(s): {}.", parts.bits());
            for (op, p) in &self.ctl.audit_log_modifier {
                parts = op.apply(parts, *p);
            }
        }
        crate::ms_dbg!(self, 8, "Checking if this request is relevant to be part of the audit logs.");
        let saved = audit.save_if_relevant(self, parts);
        if saved {
            crate::ms_dbg!(self, 8, "Request was relevant to be saved. Parts: {}", parts.bits());
        }
    }

    /// The pending disruptive intervention, if any, with the status code
    /// written into its log. Handing it out clears it: a later intervention
    /// has only what its own actions set.
    pub fn intervention(&mut self) -> Option<Intervention> {
        let it = self.outcome.intervention.take()?;
        self.outcome.is_interrupted = true;
        Some(it)
    }

    /// Tells the server log that this transaction is not in the audit log
    /// (see [`ModSecurity::report_audit_log_failure`]).
    pub(crate) fn report_audit_log_failure(&self, error: &str) {
        self.ms.report_audit_log_failure(self.log_cb_data.as_deref(), error);
    }

    /// What a persistent collection answered. When its storage failed,
    /// that is written to the debug log and the server log (see
    /// [`ModSecurity::report_storage_failure`]), and the answer is the
    /// empty one: nothing found, nothing stored.
    pub(crate) fn stored<T: Default>(&self, answer: Result<T, crate::collection::StorageError>) -> T {
        answer.unwrap_or_else(|error| {
            crate::ms_dbg!(self, 1, "Persistent collection: {}", error);
            self.ms.report_storage_failure(self.log_cb_data.as_deref(), &error);
            T::default()
        })
    }

    /// Sends a rule message to the server log callback.
    pub(crate) fn server_log(&self, rm: &RuleMessage<'_>) {
        self.ms.server_log(self.log_cb_data.as_deref(), rm, self);
    }

    /// The rule engine state: this transaction's `ctl:ruleEngine`, else
    /// `SecRuleEngine`; `None` when neither set it (the audit log says so).
    pub(crate) fn rule_engine_state(&self) -> Option<RuleEngine> {
        self.ctl.rule_engine.or(self.rules.properties.settings.rule_engine)
    }

    /// What the rule engine does. When nothing set it, the rules run and
    /// their disruptive actions do not: `DetectionOnly`.
    pub(crate) fn rule_engine(&self) -> RuleEngine {
        self.rule_engine_state().unwrap_or(RuleEngine::DetectionOnly)
    }

    /// Whether rules are evaluated: the rule engine is not `Off`.
    pub(crate) fn rules_run(&self) -> bool {
        self.rule_engine() != RuleEngine::Disabled
    }

    /// [`Self::rules_run`] for a phase that starts, which the debug log
    /// tells when its rules do not.
    fn phase_runs(&self) -> bool {
        let runs = self.rules_run();
        if !runs {
            crate::ms_dbg!(self, 4, "Rule engine disabled, returning...");
        }
        runs
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        // Deleting the file of an upload writes to the debug log, so the
        // files are deleted here, while the transaction (and its debug
        // log) is still alive.
        for mut file in std::mem::take(&mut self.body.upload_files) {
            file.delete(Some(&*self));
        }
    }
}

/// The debug log of the rule set, with the transaction id and URI on each
/// line.
impl crate::DebugSink for Transaction<'_> {
    fn debug_enabled(&self, level: u8) -> bool {
        self.rules.properties.debug_log.enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        self.rules.debug(level, &self.id, &String::from_utf8_lossy(&self.http.uri), message);
    }
}

#[cfg(test)]
mod tests {
    use crate::{ModSecurity, RulesBuilder, Transaction};

    /// What a transaction made of a request body: the result of adding it
    /// (`added`), the length kept, and the status of the intervention.
    fn outcome(t: &mut Transaction<'_>, added: bool) -> (bool, usize, Option<u16>) {
        (added, t.request_body_length(), t.intervention().map(|it| it.status))
    }

    #[test]
    fn a_body_from_a_file_is_a_body_appended_whole() {
        let dir = std::env::temp_dir().join(format!("modsec-body-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ms = ModSecurity::new();
        for config in [
            "",
            "SecRequestBodyLimit 1000\nSecRequestBodyLimitAction ProcessPartial",
            "SecRequestBodyLimit 1000\nSecRequestBodyLimitAction Reject",
        ] {
            let mut rules = RulesBuilder::new();
            rules.load(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{config}\n")).unwrap();
            let rules = rules.build();
            for size in [0, 999, 1000, 1001, 5000] {
                let body: Vec<u8> = (0..size).map(|i| b'a' + (i % 26) as u8).collect();
                let path = dir.join(format!("body-{size}"));
                std::fs::write(&path, &body).unwrap();

                let mut from_file = Transaction::new(&ms, &rules, None);
                let added = from_file.request_body_from_file(path.to_str().unwrap()).unwrap();
                let from_file = outcome(&mut from_file, added);
                let mut appended = Transaction::new(&ms, &rules, None);
                let added = appended.append_request_body(&body);
                assert_eq!(from_file, outcome(&mut appended, added), "{config:?}, {size} bytes");
            }
        }
        let rules = RulesBuilder::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        assert!(t.request_body_from_file(dir.join("absent").to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Past the limit the file is not read: an endless one is read up to
    /// one byte more than the limit.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_body_from_a_file_is_read_up_to_the_limit() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules.load("SecRequestBodyLimit 1000\nSecRequestBodyLimitAction ProcessPartial\n").unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let added = t.request_body_from_file("/dev/zero").unwrap();
        assert_eq!(outcome(&mut t, added), (false, 1000, None));
    }

    /// Runs an exchange through rules with body limits of 5 bytes that
    /// reject; the ids of the rules that matched, and whether the
    /// transaction was interrupted.
    fn run_body_limits(engine: &str, request_body: &[u8], response_body: &[u8]) -> (Vec<crate::rule::Id>, bool) {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine {engine}\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
                 SecRequestBodyLimit 5\nSecRequestBodyLimitAction Reject\n\
                 SecResponseBodyLimit 5\nSecResponseBodyLimitAction Reject\n\
                 SecRule REQUEST_BODY \"@streq abcde\" \"id:1,phase:2,pass,log\"\n\
                 SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:2,phase:2,pass,log\"\n\
                 SecRule RESPONSE_BODY \"@streq vwxyz\" \"id:3,phase:4,pass,log\"\n\
                 SecRule OUTBOUND_DATA_ERROR \"@eq 1\" \"id:4,phase:4,pass,log\"\n"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"POST", b"1.1");
        t.process_request_headers();
        assert!(t.append_request_body(request_body));
        let mut interrupted = t.intervention().is_some();
        t.process_request_body();
        t.process_response_headers(200, "HTTP 1.1");
        assert!(t.append_response_body(response_body));
        interrupted |= t.intervention().is_some();
        t.process_response_body();
        (t.rule_messages().iter().filter_map(|m| m.rule_id()).collect(), interrupted)
    }

    /// A value the connector sets (`set_tx_var`, nginx's
    /// `modsecurity_tx_var`) is `TX:key` for the rules of every phase, as
    /// if `setvar` had set it: under any case of its key, with the same
    /// debug line.
    #[test]
    fn a_tx_var_from_the_connector() {
        use crate::test_support::{has_log, rules};
        let ms = ModSecurity::new();
        let mut rules = rules();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecRule TX:SSL_JA4 \"@streq t13d1516h2\" \"id:1,phase:1,pass,log\"\n\
                 SecRule TX:ssl_ja4 \"@streq t13d1516h2\" \"id:2,phase:2,pass,log\"\n\
                 SecRule &TX:tenant \"@eq 0\" \"id:3,phase:1,pass,log\"\n",
            )
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.set_tx_var(b"ssl_ja4", b"t13d1516h2");
        t.process_request_headers();
        t.process_request_body();
        let ids: Vec<_> = t.rule_messages().iter().filter_map(|m| m.rule_id()).collect();
        assert_eq!(ids, [1, 3, 2]);
        assert!(has_log(&t, "Saving variable: TX:ssl_ja4 with value: t13d1516h2"));
    }

    /// `tx_var` reads what the rules (or the connector) set in `TX`, under
    /// any case of its key (nginx's `$modsecurity_tx_<key>`).
    #[test]
    fn a_tx_var_for_the_connector() {
        let ms = ModSecurity::new();
        let mut rules = crate::test_support::rules();
        rules.load("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,setvar:tx.Bot_Score=+3\"\n").unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        assert_eq!(t.tx_var(b"bot_score"), None);
        t.set_tx_var(b"ssl_ja4", b"t13d1516h2");
        t.process_request_headers();
        assert_eq!(t.tx_var(b"bot_score"), Some(&b"3"[..]));
        assert_eq!(t.tx_var(b"BOT_SCORE"), Some(&b"3"[..]));
        assert_eq!(t.tx_var(b"ssl_ja4"), Some(&b"t13d1516h2"[..]));
    }

    /// Why the response body is not inspected, in words.
    #[test]
    fn response_body_disabled() {
        use crate::test_support::{has_log, rules};
        for (access, said) in
            [("SecResponseBodyAccess Off\n", "SecResponseBodyAccess Off"), ("", "no SecResponseBodyAccess")]
        {
            let ms = ModSecurity::new();
            let mut rules = rules();
            rules.load(&format!("SecRuleEngine On\n{access}")).unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_response_body();
            assert!(has_log(&t, &format!("Response body is disabled ({said}): not inspected")), "{said}");
        }
    }

    /// The rules that logged when a form is posted with `config`, the
    /// status of the intervention, and the body the audit log writes.
    fn run_without_bodies(config: &str) -> (Vec<crate::rule::Id>, Option<u16>, Vec<u8>) {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\n{config}\n\
                 SecRule ARGS_POST|REQUEST_BODY \"@contains secret\" \"id:1,phase:2,pass,log\"\n\
                 SecRule ARGS_POST \"@contains secret\" \"id:2,phase:5,pass,log\"\n\
                 SecRule RESPONSE_BODY \"@contains leak\" \"id:3,phase:4,pass,log\"\n\
                 SecRule REQUEST_URI \"@contains evil\" \"id:4,phase:2,pass,log\"\n\
                 SecRule RESPONSE_STATUS \"@eq 500\" \"id:5,phase:4,deny,status:403\"\n"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/evil", b"POST", b"1.1");
        t.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
        t.process_request_headers();
        t.append_request_body(b"a=secret");
        t.process_request_body();
        t.add_response_header(b"Content-Type", b"text/html");
        t.process_response_headers(500, "HTTP 1.1");
        t.append_response_body(b"leak");
        t.process_response_body();
        let status = t.intervention().map(|it| it.status);
        t.process_logging();
        let logged = t.logged_request_body().into_owned();
        (t.rule_messages().iter().filter_map(|m| m.rule_id()).collect(), status, logged)
    }

    /// Without access to a body the rules of its phase still run on the
    /// rest of the transaction; the request body is not parsed (no
    /// `ARGS_POST` in any phase) and the audit log does not write it.
    #[test]
    fn the_rules_of_a_body_phase_run_without_the_body() {
        let both = "SecRequestBodyAccess On\nSecResponseBodyAccess On";
        assert_eq!(run_without_bodies(both), (vec![1, 4, 3, 5, 2], Some(403), b"a=secret".to_vec()));
        for config in [
            "SecRequestBodyAccess Off\nSecResponseBodyAccess Off",
            // Response bodies are not inspected unless said so.
            "SecRequestBodyAccess Off",
            "SecRequestBodyAccess On\nSecAction \"id:9,phase:1,nolog,ctl:requestBodyAccess=Off\"",
        ] {
            assert_eq!(run_without_bodies(config), (vec![4, 5], Some(403), Vec::new()), "{config}");
        }
        // A response content type that is not inspected.
        let listed = format!("{both}\nSecResponseBodyMimeType application/json");
        assert_eq!(run_without_bodies(&listed), (vec![1, 4, 5, 2], Some(403), b"a=secret".to_vec()));
    }

    /// With `Reject` and an engine that only detects, the rules see the
    /// body up to the limit: what `On` would have rejected.
    #[test]
    fn detection_only_sees_the_body_up_to_the_limit() {
        assert_eq!(run_body_limits("DetectionOnly", b"abcdefghij", b"vwxyz0123"), (vec![1, 2, 3, 4], false));
        assert_eq!(run_body_limits("On", b"abcdefghij", b"vwxyz0123"), (vec![2, 4], true));
        assert_eq!(run_body_limits("DetectionOnly", b"abcde", b"vwxyz"), (vec![1, 3], false));
    }

    /// The ids generated in one second are all different. (With a hundred
    /// million possible ids a second, two of a hundred thousand
    /// transactions had the same one more often than not.)
    #[test]
    fn generated_ids_do_not_collide() {
        let ids: std::collections::HashSet<String> =
            (0..100_000).map(|_| super::transaction_id(None, 1_700_000_000)).collect();
        assert_eq!(ids.len(), 100_000);
        let id = ids.iter().next().unwrap();
        assert!(id.starts_with("1700000000") && id.bytes().all(|b| b.is_ascii_digit() || b == b'.'), "{id}");
        assert_eq!(super::transaction_id(Some("given"), 0), "given");
    }
    /// An id is a part of file names as it is only when it is plain; any
    /// other gives a name of its own, in which nothing is a path. An upload
    /// of a transaction with such an id is saved. (The id was put in the
    /// name as it was: with a `/` the file could not be created.)
    #[test]
    fn an_id_in_a_file_name() {
        let ms = ModSecurity::new();
        let dir = std::env::temp_dir().join(format!("msrs-id-in-file-name-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut rules = RulesBuilder::new();
        let conf = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecUploadDir {}\nSecTmpSaveUploadedFiles On\nSecUploadKeepFiles On\n",
            dir.display()
        );
        rules.load(&conf).unwrap();
        let rules = rules.build();
        let name = |id: &str| Transaction::with_id(&ms, &rules, id, None).id_in_file_name().into_owned();
        assert_eq!(name("plain-id_1.2"), "plain-id_1.2");
        let long = "x".repeat(97);
        let ids = ["a/b", "a_b", "a b", "a\0b", "", "../..", "..", long.as_str()];
        let names: Vec<String> = ids.iter().map(|id| name(id)).collect();
        assert_eq!(&names[0][..4], "a_b-");
        assert_eq!(names[1], "a_b");
        assert_eq!(names[5].len(), "_____-".len() + 16);
        assert_eq!(names[6], "..");
        assert_eq!(names[7].len(), 96 + 1 + 16);
        for (n, name) in names.iter().enumerate() {
            assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)), "{name}");
            assert!(!names[..n].contains(name), "{name}");
        }

        let mut t = Transaction::with_id(&ms, &rules, "a/../b", None);
        t.process_uri(b"/", b"POST", b"1.1");
        t.add_request_header(b"Content-Type", b"multipart/form-data; boundary=0000");
        t.process_request_headers();
        t.append_request_body(
            b"--0000\r\nContent-Disposition: form-data; name=\"f\"; filename=\"f.txt\"\r\n\r\ncontent\r\n--0000--\r\n",
        );
        t.process_request_body();
        t.process_logging();
        drop(t);
        let saved: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(saved.len(), 1, "{saved:?}");
        assert!(saved[0].to_string_lossy().contains("-a_.._b-"), "{saved:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
