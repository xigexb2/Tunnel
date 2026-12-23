//! The audit log: its configuration (`SecAuditEngine`, `SecAuditLog*`),
//! which transactions are relevant, and the writers that save them.

#[cfg(all(test, feature = "audit-log-encryption"))]
mod encrypted_entry_tests;
pub mod encryption;
pub mod format;
pub mod writer;

use crate::audit_log::writer::Writer;
use crate::transaction::Transaction;
use modsecurity_native::regex::{Case, Lines, Regex};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogType {
    Serial,
    Parallel,
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogStatus {
    // The debug log prints these numbers.
    On = 1,
    Off = 2,
    RelevantOnly = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogFormat {
    Json,
    Native,
}

/// `ctl:auditLogParts=+X` / `-X`: whether parts are added or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartsChange {
    Add,
    Remove,
}

/// `SecAuditLogRelevantStatus`: the pattern and its regex, compiled once.
#[derive(Debug, Clone)]
struct RelevantStatus {
    pattern: String,
    re: Arc<Regex>,
}

impl RelevantStatus {
    /// `None` for an empty pattern, which matches no status; an error
    /// for a pattern that does not compile.
    fn new(pattern: &str) -> Result<Option<Self>, String> {
        if pattern.is_empty() {
            return Ok(None);
        }
        let re = Regex::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi)
            .map_err(|_| format!("Invalid regular expression: {pattern}"))?;
        Ok(Some(RelevantStatus { pattern: pattern.to_string(), re: Arc::new(re) }))
    }
}

/// The value of a directive; an empty one is a directive that was not
/// given.
fn given(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_string())
}

/// The audit log configuration (`SecAuditEngine`, `SecAuditLog*`) and the
/// writer that saves the relevant transactions.
#[derive(Debug, Default)]
pub struct AuditLog {
    /// `SecAuditLog`: the file (or the URL) of the log.
    log: Option<String>,
    /// `SecAuditLog2`: the file of the index of a parallel log, in place
    /// of `SecAuditLog`.
    log2: Option<String>,
    /// `SecAuditLogStorageDir`: where a parallel log has its entries.
    storage_dir: Option<String>,
    /// `SecAuditLogPrefix`: what the lines of a native entry start with.
    prefix: Option<String>,
    /// `SecAuditLogFormat` (native when not set).
    format: Option<AuditLogFormat>,

    /// `SecAuditLogParts`, when set.
    parts: Option<Parts>,
    /// `SecAuditLogFileMode` / `SecAuditLogDirMode`, when set.
    file_permission: Option<u32>,
    directory_permission: Option<u32>,

    /// `SecAuditEngine` (off when not set).
    status: Option<AuditLogStatus>,
    /// `SecAuditLogType` (serial when not set).
    audit_type: Option<AuditLogType>,
    /// `SecAuditLogRelevantStatus` (`None` when not set or empty).
    relevant: Option<RelevantStatus>,

    /// The writer, with the files it opened. It has no reference to this
    /// `AuditLog`: the owner passes itself to every write.
    writer: Option<Writer>,
    /// Rules have at least one `ctl:auditEngine` action On or RelevantOnly.
    ctl_audit_engine_active: bool,

    /// `SecAuditLogEncryptionKey`, when set.
    encryption_key: Option<Arc<encryption::PublicKey>>,
    /// `SecAuditLogEncryptedParts`, when set.
    encrypted_parts: Option<Parts>,
    /// `SecAuditLogEncryptionCipher`, when set.
    encryption_cipher: Option<encryption::Cipher>,
}

bitflags::bitflags! {
    /// The parts of an audit log entry (`SecAuditLogParts`). The bit
    /// values are fixed: the debug log shows a set of parts as that
    /// number.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Parts: i32 {
        /// The entry header (always written).
        const A = 2;
        /// Request headers.
        const B = 4;
        /// Request body.
        const C = 8;
        /// Intermediary response headers. Not implemented: the native
        /// format writes an empty section.
        const D = 16;
        /// Response body.
        const E = 32;
        /// Response headers.
        const F = 64;
        /// Actual response body. Not implemented: the native format writes
        /// an empty section.
        const G = 128;
        /// The trailer: the rule messages (and, in JSON, the producer).
        const H = 256;
        /// The request body without the files of a multipart body, in place
        /// of C. Not implemented: the native format writes an empty section.
        const I = 512;
        /// The files of a multipart body. Not implemented: the native format
        /// writes an empty section.
        const J = 1024;
        /// Every rule that matched. Not implemented: the native format
        /// writes an empty section.
        const K = 2048;
        /// The end of the entry (always written).
        const Z = 4096;
    }
}

impl Parts {
    /// The parts logged when `SecAuditLogParts` is not set.
    pub const DEFAULT: Parts = Parts::A.union(Parts::B).union(Parts::C).union(Parts::F).union(Parts::H).union(Parts::Z);

    /// The letters of the parts, in order.
    pub const LETTERS: &'static str = "ABCDEFGHIJKZ";

    /// Whether `c` is the letter of a part (in upper case, as
    /// `ctl:auditLogParts` takes them).
    pub fn is_letter(c: u8) -> bool {
        Self::LETTERS.as_bytes().contains(&c)
    }

    /// The parts whose letter (either case) appears anywhere in `letters`;
    /// other bytes are ignored.
    pub fn from_letters(letters: &str) -> Parts {
        const LETTERS: [(u8, Parts); 12] = [
            (b'A', Parts::A),
            (b'B', Parts::B),
            (b'C', Parts::C),
            (b'D', Parts::D),
            (b'E', Parts::E),
            (b'F', Parts::F),
            (b'G', Parts::G),
            (b'H', Parts::H),
            (b'I', Parts::I),
            (b'J', Parts::J),
            (b'K', Parts::K),
            (b'Z', Parts::Z),
        ];
        let b = letters.as_bytes();
        LETTERS
            .iter()
            .filter(|(c, _)| b.contains(c) || b.contains(&c.to_ascii_lowercase()))
            .fold(Parts::empty(), |acc, (_, p)| acc | *p)
    }
}

impl Parts {
    /// The letters of the parts, in order (`ABCFHZ`).
    pub fn letters(self) -> String {
        Self::LETTERS.chars().filter(|&c| self.contains(Parts::from_letters(&c.to_string()))).collect()
    }
}

impl PartsChange {
    /// `parts` after this change of `changed` (`ctl:auditLogParts=+E`,
    /// `=-FH`).
    pub fn apply(self, parts: Parts, changed: Parts) -> Parts {
        match self {
            PartsChange::Add => parts | changed,
            PartsChange::Remove => parts - changed,
        }
    }
}

impl AuditLog {
    #[cfg_attr(not(unix), allow(dead_code))]
    const DEFAULT_FILE_PERMISSION: u32 = 0o640;
    const DEFAULT_DIRECTORY_PERMISSION: u32 = 0o750;

    /// A configuration with nothing set.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_storage_dir_mode(&mut self, permission: u32) {
        self.directory_permission = Some(permission);
    }

    pub fn set_file_mode(&mut self, permission: u32) {
        self.file_permission = Some(permission);
    }

    pub fn set_status(&mut self, status: AuditLogStatus) {
        self.status = Some(status);
    }

    /// `SecAuditLogRelevantStatus`: fails when the pattern does not
    /// compile.
    pub fn set_relevant_status(&mut self, relevant_status: &str) -> Result<(), String> {
        self.relevant = RelevantStatus::new(relevant_status)?;
        Ok(())
    }

    pub fn set_log(&mut self, path: &str) {
        self.log = given(path);
    }

    /// `SecAuditLog` (empty when not set).
    pub fn log(&self) -> &str {
        self.log.as_deref().unwrap_or_default()
    }

    pub fn set_log2(&mut self, path: &str) {
        self.log2 = given(path);
    }

    pub fn set_storage_dir(&mut self, path: &str) {
        self.storage_dir = given(path);
    }

    pub fn set_prefix(&mut self, prefix: &str) {
        self.prefix = given(prefix);
    }

    pub fn set_format(&mut self, format: AuditLogFormat) {
        self.format = Some(format);
    }

    pub fn directory_permission(&self) -> u32 {
        self.directory_permission.unwrap_or(Self::DEFAULT_DIRECTORY_PERMISSION)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn file_permission(&self) -> u32 {
        self.file_permission.unwrap_or(Self::DEFAULT_FILE_PERMISSION)
    }

    /// The parts to log: `SecAuditLogParts` or the default ones.
    pub fn parts(&self) -> Parts {
        self.parts.unwrap_or(Parts::DEFAULT)
    }

    pub fn set_parts(&mut self, parts: &str) {
        self.parts = Some(Parts::from_letters(parts));
    }

    pub fn set_type(&mut self, audit_type: AuditLogType) {
        self.audit_type = Some(audit_type);
    }

    pub fn set_encryption_key(&mut self, key: encryption::PublicKey) {
        self.encryption_key = Some(Arc::new(key));
    }

    /// `SecAuditLogEncryptedParts`. A part listed here is never written in
    /// clear: without a key to encrypt it with (`SecAuditLogEncryptionKey`,
    /// which may come from another configuration merged later), or in the
    /// native format, which has no place for an encrypted entry, the entry
    /// leaves it out.
    pub fn set_encrypted_parts(&mut self, parts: &str) {
        self.encrypted_parts = Some(Parts::from_letters(parts));
    }

    pub fn set_encryption_cipher(&mut self, cipher: encryption::Cipher) {
        self.encryption_cipher = Some(cipher);
    }

    /// The parts written encrypted (`SecAuditLogEncryptedParts`, none when
    /// not set). C and I are both the request body (I without the uploaded
    /// files): either one encrypted encrypts both, so that the one in
    /// clear does not show what the other hides.
    pub fn encrypted_parts(&self) -> Parts {
        let parts = self.encrypted_parts.unwrap_or(Parts::empty());
        if parts.intersects(Parts::C | Parts::I) { parts | Parts::C | Parts::I } else { parts }
    }

    /// The key and the cipher to encrypt with, when parts are encrypted.
    pub(crate) fn encryption(&self) -> Option<(&encryption::PublicKey, encryption::Cipher)> {
        let key = self.encryption_key.as_deref().filter(|_| !self.encrypted_parts().is_empty())?;
        Some((key, self.encryption_cipher.unwrap_or_default()))
    }

    /// Whether the request data of the rule messages is masked wherever
    /// they are written (the error log, the intervention, the audit log):
    /// when part H is encrypted, that data is only in the encrypted entry.
    pub fn masks_message_data(&self) -> bool {
        self.encrypted_parts().contains(Parts::H)
    }

    /// (Re)creates the writer for the configured type. The `Err` carries
    /// the error message.
    pub fn init(&mut self) -> Result<(), String> {
        if matches!(self.status, None | Some(AuditLogStatus::Off)) && !self.ctl_audit_engine_active {
            self.writer = None;
            return Ok(());
        }

        // The new writer opens its files before the previous one releases
        // its own (with the assignment), so a file both use stays open. If
        // it fails, what it opened is released and the previous writer is
        // kept.
        let writer = Writer::open(self)?;
        self.writer = Some(writer);
        Ok(())
    }

    /// Writes the `parts` of the transaction to the audit log: always
    /// when the engine is on; with `RelevantOnly`, when the response
    /// status is relevant or a rule message is to be audit logged.
    /// Returns `false` when such a transaction was not relevant or
    /// writing failed, and `true` otherwise: also when the engine is off
    /// and when there is no writer, which save nothing.
    pub fn save_if_relevant(&self, t: &Transaction<'_>, parts: Parts) -> bool {
        // A `ctl:auditEngine` of the transaction overrides the configuration.
        let status = t.ctl.audit_engine.or(self.status);
        let transaction_audit_log_status = match status {
            Some(s @ (AuditLogStatus::On | AuditLogStatus::RelevantOnly)) => s,
            None | Some(AuditLogStatus::Off) => {
                crate::ms_dbg!(t, 5, "Audit log engine was not set.");
                // `true`: the caller then logs "Request was relevant to be
                // saved", which the regression test "SecDefaultAction:
                // status + redirect" (config-secdefaultaction.json) expects
                // of a configuration without an audit engine.
                return true;
            }
        };

        let save_anyway = t.outcome.rule_messages.iter().any(|m| m.audit_log);

        if transaction_audit_log_status == AuditLogStatus::RelevantOnly
            && !self.is_relevant(t.http.http_code_returned)
            && !save_anyway
        {
            crate::ms_dbg!(
                t,
                9,
                "Return code `{}' is not interesting to audit logs, relevant code(s): `{}'.",
                t.http.http_code_returned,
                self.relevant.as_ref().map_or("", |r| r.pattern.as_str())
            );
            return false;
        }

        crate::ms_dbg!(t, 5, "Saving this request as part of the audit logs.");
        match &self.writer {
            None => {
                crate::ms_dbg!(t, 1, "Internal error, audit log writer is null");
            }
            Some(w) => {
                if let Err(error) = w.write(self, t, parts) {
                    crate::ms_dbg!(t, 1, "Cannot save the audit log: {}", error);
                    t.report_audit_log_failure(&error);
                    return false;
                }
            }
        }

        true
    }

    pub fn is_relevant(&self, status: u16) -> bool {
        self.relevant.as_ref().is_some_and(|r| r.re.is_match(status.to_string().as_bytes()))
    }

    pub fn set_ctl_audit_engine_active(&mut self) {
        self.ctl_audit_engine_active = true;
    }

    /// Overrides this configuration with the values set in `from`, then
    /// re-initialises the writer.
    pub fn merge(&mut self, from: &AuditLog) -> Result<(), String> {
        fn replace<T: Clone>(to: &mut Option<T>, from: &Option<T>) {
            if from.is_some() {
                to.clone_from(from);
            }
        }
        replace(&mut self.log, &from.log);
        replace(&mut self.log2, &from.log2);
        replace(&mut self.storage_dir, &from.storage_dir);
        replace(&mut self.prefix, &from.prefix);
        replace(&mut self.relevant, &from.relevant);
        replace(&mut self.file_permission, &from.file_permission);
        replace(&mut self.directory_permission, &from.directory_permission);
        replace(&mut self.audit_type, &from.audit_type);
        replace(&mut self.status, &from.status);
        replace(&mut self.parts, &from.parts);
        replace(&mut self.format, &from.format);
        replace(&mut self.encryption_key, &from.encryption_key);
        replace(&mut self.encryption_cipher, &from.encryption_cipher);
        replace(&mut self.encrypted_parts, &from.encrypted_parts);

        self.ctl_audit_engine_active |= from.ctl_audit_engine_active;

        self.init()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::rule::{Rule, RuleKind};
    use crate::rules_set::properties::RuleEngine;
    use crate::rules_set::{Rules, RulesBuilder};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    const ABFHZ: Parts = Parts::A.union(Parts::B).union(Parts::F).union(Parts::H).union(Parts::Z);

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("msrs-auditlog-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn p(d: &Path, f: &str) -> String {
        d.join(f).to_str().unwrap().to_string()
    }

    /// Runs one transaction (a POST with two request headers and a 200
    /// response) through logging; `f` is called before the logging phase.
    fn run(rules: &Rules, id: &str, f: impl FnOnce(&mut Transaction<'_>)) {
        let ms = ModSecurity::new();
        let mut t = Transaction::with_id(&ms, rules, id, None);
        t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
        t.process_uri(b"/a?x=1", b"POST", b"1.1");
        t.add_request_header(b"Host", b"example.com");
        t.add_request_header(b"User-Agent", b"UA");
        t.process_request_headers();
        t.add_response_header(b"Content-Type", b"text/plain");
        t.process_response_headers(200, "HTTP 1.1");
        f(&mut t);
        t.process_logging();
    }

    fn rules_with(configure: impl FnOnce(&mut AuditLog)) -> Rules {
        let mut rules = RulesBuilder::new();
        rules.properties.settings.rule_engine = Some(RuleEngine::Enabled);
        let mut from = AuditLog::new();
        from.set_status(AuditLogStatus::On);
        from.set_parts("ABFHZ");
        configure(&mut from);
        rules.properties.audit_log.merge(&from).unwrap();
        rules.build()
    }

    /// Replaces the boundary and the date so that entries can be compared.
    fn normalize_native(log: &str) -> String {
        log.lines()
            .map(|l| {
                if l.starts_with("---") && l.ends_with("--") && l.len() == 17 {
                    format!("---BOUNDARY---{}", &l[14..])
                } else if l.starts_with('[') {
                    format!("[DATE]{}", &l[l.find(']').unwrap() + 1..])
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    const NATIVE_ENTRY: &str = "---BOUNDARY---A--\n\
        [DATE] ID 1.2.3.4 1234 5.6.7.8 80\n\
        ---BOUNDARY---B--\n\
        POST /a?x=1 HTTP/1.1\n\
        Host: example.com\n\
        User-Agent: UA\n\
        \n\
        ---BOUNDARY---F--\n\
        HTTP/1.1 200\n\
        Content-Type: text/plain\n\
        \n\
        ---BOUNDARY---H--\n\
        \n\
        ---BOUNDARY---Z--\n\n";

    #[test]
    fn parts_parsing() {
        let mut a = AuditLog::new();
        assert_eq!(a.parts(), ABFHZ | Parts::C);
        assert_eq!(a.parts(), Parts::DEFAULT);
        a.set_parts("abfhz");
        assert_eq!(a.parts(), ABFHZ);
        a.set_parts("");
        assert_eq!(a.parts(), Parts::empty());
        // Every letter anywhere in the string counts, other bytes are ignored.
        a.set_parts("x-K+jIgEdCa");
        assert_eq!(a.parts().bits(), 2 | 8 | 16 | 32 | 128 | 512 | 1024 | 2048);
        assert_eq!(PartsChange::Add.apply(ABFHZ, Parts::from_letters("+E")), ABFHZ | Parts::E);
        assert_eq!(PartsChange::Add.apply(Parts::empty(), Parts::from_letters("kz")), Parts::K | Parts::Z);
        assert_eq!(PartsChange::Remove.apply(ABFHZ, Parts::from_letters("-b")), ABFHZ - Parts::B);
        assert_eq!(PartsChange::Remove.apply(ABFHZ, Parts::from_letters("E")), ABFHZ);
    }

    #[test]
    fn permissions_and_merge() {
        let mut a = AuditLog::new();
        assert_eq!(a.file_permission(), 0o640);
        assert_eq!(a.directory_permission(), 0o750);

        let mut from = AuditLog::new();
        from.set_log("p1");
        from.set_prefix("pre");
        from.set_file_mode(0o600);
        from.set_relevant_status("^5").unwrap();
        from.set_format(AuditLogFormat::Json);
        // Status not set: the merge succeeds without creating a writer.
        a.set_log2("keep");
        a.set_parts("AZ");
        a.merge(&from).unwrap();
        assert_eq!(a.log(), "p1");
        assert_eq!(a.log2.as_deref(), Some("keep"));
        assert_eq!(a.prefix.as_deref(), Some("pre"));
        assert_eq!(a.file_permission(), 0o600);
        assert_eq!(a.directory_permission(), 0o750);
        assert_eq!(a.parts(), Parts::A | Parts::Z);
        assert_eq!(a.format, Some(AuditLogFormat::Json));
        assert!(a.writer.is_none());
        assert!(a.is_relevant(500));
        assert!(!a.is_relevant(404));

        // What is not set, or is empty, does not override.
        let mut empty = AuditLog::new();
        empty.set_log("");
        a.merge(&empty).unwrap();
        assert_eq!(a.log(), "p1");
        assert_eq!(a.parts(), Parts::A | Parts::Z);

        // A serial writer needs a file it can open.
        let mut from = AuditLog::new();
        from.set_status(AuditLogStatus::On);
        from.set_log("/nonexistent-dir/x/audit.log");
        assert_eq!(
            a.merge(&from).unwrap_err(),
            "Failed to open file: /nonexistent-dir/x/audit.log: No such file or directory"
        );
        assert!(a.writer.is_none());

        // ctl:auditEngine alone enables the writer.
        let d = temp_dir("ctl");
        let mut a = AuditLog::new();
        let mut from = AuditLog::new();
        from.set_ctl_audit_engine_active();
        from.set_log(&p(&d, "a.log"));
        a.merge(&from).unwrap();
        assert!(a.writer.is_some());
    }

    #[test]
    fn relevance() {
        let mut a = AuditLog::new();
        assert!(!a.is_relevant(500), "no SecAuditLogRelevantStatus");
        a.set_relevant_status("^(?:5|4(?!04))").unwrap();
        assert!(a.is_relevant(500));
        assert!(a.is_relevant(403));
        assert!(!a.is_relevant(404));
        assert!(!a.is_relevant(200));

        let d = temp_dir("relevant");
        let log = p(&d, "serial.log");
        let rules = rules_with(|a| {
            a.set_status(AuditLogStatus::RelevantOnly);
            a.set_relevant_status("^5").unwrap();
            a.set_log(&log);
        });
        // 200: not relevant, nothing written.
        run(&rules, "not-relevant", |_| {});
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "");
        // A rule message without noauditlog forces the entry.
        let rule: &'static Rule = Box::leak(Box::new(Rule::new(Default::default(), "file", 1, RuleKind::SecAction)));
        run(&rules, "forced", |t| t.outcome.rule_messages.push(RuleMessage::new(rule)));
        assert!(std::fs::read_to_string(&log).unwrap().contains(" forced 1.2.3.4 "));
        // ... unless it is marked noauditlog.
        run(&rules, "noaudit", |t| {
            let mut m = RuleMessage::new(rule);
            m.audit_log = false;
            t.outcome.rule_messages.push(m);
        });
        assert!(!std::fs::read_to_string(&log).unwrap().contains("noaudit"));
        // A relevant status code.
        run(&rules, "status500", |t| t.http.http_code_returned = 500);
        assert!(std::fs::read_to_string(&log).unwrap().contains(" status500 "));
        // ctl:auditEngine=Off wins over the configuration.
        run(&rules, "ctl-off", |t| {
            t.http.http_code_returned = 500;
            t.ctl.audit_engine = Some(AuditLogStatus::Off);
        });
        assert!(!std::fs::read_to_string(&log).unwrap().contains("ctl-off"));
        // ctl:auditEngine=On saves a non relevant transaction.
        run(&rules, "ctl-on", |t| t.ctl.audit_engine = Some(AuditLogStatus::On));
        assert!(std::fs::read_to_string(&log).unwrap().contains(" ctl-on "));
    }

    #[test]
    fn serial_writer() {
        let d = temp_dir("serial");
        let native = p(&d, "serial.log");
        let json = p(&d, "serial.json");
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Serial);
            a.set_log(&native);
        });
        run(&rules, "id-serial", |_| {});
        let out = std::fs::read_to_string(&native).unwrap();
        assert_eq!(normalize_native(&out) + "\n", NATIVE_ENTRY.replace("ID", "id-serial"));
        // Appends.
        run(&rules, "id-serial2", |_| {});
        assert!(std::fs::read_to_string(&native).unwrap().starts_with(&out));

        let rules = rules_with(|a| {
            a.set_format(AuditLogFormat::Json);
            a.set_log(&json);
        });
        run(&rules, "id-json", |_| {});
        let out = std::fs::read_to_string(&json).unwrap();
        let date_start = out.find("\"time_stamp\":\"").unwrap() + 14;
        let date_end = date_start + out[date_start..].find("\",\"server_id\"").unwrap();
        let out = format!("{}DATE{}", &out[..date_start], &out[date_end..]);
        assert_eq!(
            out,
            format!(
                "{{\"transaction\":{{\"client_ip\":\"1.2.3.4\",\"time_stamp\":\"DATE\",\"server_id\":\"{}\",\
                 \"client_port\":1234,\"host_ip\":\"5.6.7.8\",\"host_port\":80,\"unique_id\":\"id-json\",\
                 \"is_interrupted\":false,\"request\":{{\"method\":\"POST\",\"http_version\":\"1.1\",\
                 \"hostname\":\"5.6.7.8\",\"uri\":\"/a?x=1\",\"headers\":{{\"Host\":\"example.com\",\
                 \"User-Agent\":\"UA\"}}}},\"response\":{{\"http_code\":200,\"headers\":{{\"Content-Type\":\
                 \"text/plain\"}}}},\"producer\":{{\"modsecurity\":\"ModSecurity v3.0.18 (Linux)\",\
                 \"connector\":\"\",\"secrules_engine\":\"Enabled\",\"components\":[]}},\"messages\":[],\
                 \"score_removals\":[]}}}}\n",
                crate::server_id::server_id()
            )
        );
    }

    /// What follows a NUL byte in a header is logged (C++ writes the
    /// header up to it).
    #[test]
    fn nul_byte_in_a_header() {
        let d = temp_dir("nul");
        let native = p(&d, "nul.log");
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Serial);
            a.set_log(&native);
        });
        run(&rules, "id-nul", |t| {
            t.add_request_header(b"X-Request", b"before\0after");
            t.add_response_header(b"X-Response", b"before\0after");
        });
        let out = std::fs::read(&native).unwrap();
        let has = |line: &[u8]| out.windows(line.len()).any(|w| w == line);
        assert!(has(b"X-Request: before\0after\n") && has(b"X-Response: before\0after\n"));
    }

    /// Checks the entry file of a parallel writer and returns its path.
    fn check_parallel_entry(storage: &Path, id: &str, t: i64, mode: u32) -> String {
        let day = crate::utils::system::strftime_local(t, "%Y%m%d");
        let minute = crate::utils::system::strftime_local(t, "%Y%m%d-%H%M");
        let second = crate::utils::system::strftime_local(t, "%Y%m%d-%H%M%S");
        let file = storage.join(&day).join(&minute).join(format!("{}-{}", second, id));
        let meta = std::fs::metadata(&file).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, mode);
        file.to_str().unwrap().to_string()
    }

    fn check_index(index: &str, id: &str, file: &str) {
        let content = std::fs::read_to_string(file).unwrap();
        let md5 = crate::utils::string::string_to_hex(&<md5::Md5 as md5::Digest>::digest(content.as_bytes()));
        let line = std::fs::read_to_string(index).unwrap();
        let after_date = &line[line.find(']').unwrap() + 1..];
        assert!(line.starts_with("example.com 1.2.3.4 - ["), "{}", line);
        assert_eq!(
            after_date,
            format!(" \"POST /a?x=1 HTTP/1.1\" 200 0 - \"UA\" {} - {} 0 {} md5:{}\n", id, file, content.len(), md5)
        );
    }

    #[test]
    fn parallel_writer() {
        // The directories are created with mkdir (umask applies).
        let umask = {
            let m = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
            rustix::process::umask(m);
            m.as_raw_mode()
        };
        let d = temp_dir("parallel");
        let storage = d.join("par");
        let before = crate::utils::system::now();

        // SecAuditLog only: index into SecAuditLog, custom modes.
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
            a.set_storage_dir(storage.to_str().unwrap());
            a.set_log(&p(&d, "index1.log"));
            a.set_file_mode(0o600);
            a.set_storage_dir_mode(0o700);
        });
        let ms = ModSecurity::new();
        let t = Transaction::with_id(&ms, &rules, "id-par1", None);
        let ts = t.time_stamp;
        assert!(ts >= before);
        drop(t);
        run(&rules, "id-par1", |t| t.time_stamp = ts);
        assert_eq!(std::fs::metadata(&storage).unwrap().permissions().mode() & 0o777, 0o700 & !umask);
        let file = check_parallel_entry(&storage, "id-par1", ts, 0o600 & !umask);
        assert_eq!(
            normalize_native(&std::fs::read_to_string(&file).unwrap()) + "\n",
            NATIVE_ENTRY.replace("ID", "id-par1")
        );
        check_index(&p(&d, "index1.log"), "id-par1", &file);

        // SecAuditLog and SecAuditLog2: index into SecAuditLog2; the other
        // is not opened.
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
            a.set_storage_dir(storage.to_str().unwrap());
            a.set_log(&p(&d, "index1b.log"));
            a.set_log2(&p(&d, "index2.log"));
        });
        run(&rules, "id-par2", |t| t.time_stamp = ts);
        let file = check_parallel_entry(&storage, "id-par2", ts, 0o640 & !umask);
        assert!(!d.join("index1b.log").exists());
        check_index(&p(&d, "index2.log"), "id-par2", &file);

        // SecAuditLog2 only.
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
            a.set_storage_dir(storage.to_str().unwrap());
            a.set_log2(&p(&d, "index2b.log"));
        });
        run(&rules, "id-par3", |t| t.time_stamp = ts);
        let file = check_parallel_entry(&storage, "id-par3", ts, 0o640 & !umask);
        check_index(&p(&d, "index2b.log"), "id-par3", &file);

        // JSON, no index; default directory mode.
        let storage_json = d.join("parjson");
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
            a.set_format(AuditLogFormat::Json);
            a.set_storage_dir(storage_json.to_str().unwrap());
        });
        run(&rules, "id-par4", |t| t.time_stamp = ts);
        let day = storage_json.join(crate::utils::system::strftime_local(ts, "%Y%m%d"));
        assert_eq!(std::fs::metadata(&day).unwrap().permissions().mode() & 0o777, 0o750 & !umask);
        let file = check_parallel_entry(&storage_json, "id-par4", ts, 0o640 & !umask);
        assert!(std::fs::read_to_string(file).unwrap().contains("\"unique_id\":\"id-par4\""));
    }

    /// The id of a transaction can come from the client (nginx:
    /// `modsecurity_transaction_id "$http_x_request_id"`). Whatever it is,
    /// the entry is written, in a file of its own in the directory of its
    /// minute. (The id was put in the file name as it was: with a `/`, a
    /// NUL or 250 bytes the entry could not be written, and was lost.)
    #[test]
    fn parallel_writer_with_any_transaction_id() {
        let d = temp_dir("parallel-ids");
        let storage = d.join("par");
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
            a.set_format(AuditLogFormat::Json);
            a.set_storage_dir(storage.to_str().unwrap());
        });
        let ts = crate::utils::system::now();
        let minute = storage
            .join(crate::utils::system::strftime_local(ts, "%Y%m%d"))
            .join(crate::utils::system::strftime_local(ts, "%Y%m%d-%H%M"));
        let long = "x".repeat(250);
        let ids = ["plain-id_1.2", "a/b", "../../../escaped", "a b", "", "tab\tquote\"", long.as_str(), "a_b", "a\0b"];
        for (n, id) in ids.iter().enumerate() {
            run(&rules, id, |t| t.time_stamp = ts);
            let files: Vec<_> = std::fs::read_dir(&minute).unwrap().map(|entry| entry.unwrap()).collect();
            assert_eq!(files.len(), n + 1, "{id:?}: a file of its own");
            assert!(files.iter().all(|entry| entry.file_type().unwrap().is_file()), "{id:?}");
        }
        // The id is in the entry as it is; the plain one is the file name.
        let second = crate::utils::system::strftime_local(ts, "%Y%m%d-%H%M%S");
        assert!(minute.join(format!("{second}-plain-id_1.2")).is_file());
        let entries: Vec<String> =
            std::fs::read_dir(&minute).unwrap().map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap()).collect();
        assert!(entries.iter().any(|entry| entry.contains(r#""unique_id":"../../../escaped""#)), "{entries:?}");
        // Nothing but the days in the storage directory, nothing beside it.
        assert_eq!(std::fs::read_dir(&storage).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
    }

    /// An entry that cannot be written is an error, and has no index
    /// line. (The write error was ignored, and the index named a file
    /// that was empty or cut short.)
    #[test]
    fn an_entry_that_is_not_written_has_no_index_line() {
        let d = temp_dir("parfull");
        let (index, storage) = (p(&d, "index.log"), d.join("entries"));
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
            a.set_log(&index);
            a.set_storage_dir(storage.to_str().unwrap());
        });
        let ms = ModSecurity::new();
        let mut t = Transaction::with_id(&ms, &rules, "id-full", None);
        t.time_stamp = 1_700_000_000;
        // The entry's file is a device that takes no data.
        let time = |format: &str| crate::utils::system::strftime_local(t.time_stamp, format);
        let minute = storage.join(time("%Y%m%d")).join(time("%Y%m%d-%H%M"));
        std::fs::create_dir_all(&minute).unwrap();
        std::os::unix::fs::symlink("/dev/full", minute.join(format!("{}-id-full", time("%Y%m%d-%H%M%S")))).unwrap();

        let audit = &rules.properties.audit_log;
        let error = audit.writer.as_ref().unwrap().write(audit, &t, ABFHZ).unwrap_err();
        assert!(error.starts_with("Not able to write: "), "{error}");
        assert_eq!(std::fs::read_to_string(&index).unwrap(), "");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn parallel_writer_errors() {
        // No storage directory.
        let ms = ModSecurity::new();
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
        });
        let t = Transaction::with_id(&ms, &rules, "x", None);
        let w = Writer::Parallel { index: None };
        assert_eq!(w.write(&rules.properties.audit_log, &t, ABFHZ).unwrap_err(), "Log path is not valid.");
        // Not able to create the storage directory.
        let mut a = AuditLog::new();
        a.set_status(AuditLogStatus::On);
        a.set_type(AuditLogType::Parallel);
        a.set_storage_dir("/nonexistent-dir/x");
        let e = a.init().unwrap_err();
        assert!(e.starts_with("Not able to create directory: /nonexistent-dir/x: "), "{}", e);
        // A name that cannot be passed to mkdir is an error like another.
        a.set_storage_dir("/tmp/a\0b");
        assert!(a.init().unwrap_err().starts_with("Not able to create directory: /tmp/a\0b: "));
    }

    /// Re-initialising with another `SecAuditLog` (a later configuration
    /// merged into the rule set) keeps the new file open and releases the
    /// old one. (C++ released the new configuration's files with the old
    /// writer: the new log was closed and the old one stayed open.)
    #[test]
    fn reinit_with_another_file() {
        let d = temp_dir("reinit");
        let (first, second) = (p(&d, "first.log"), p(&d, "second.log"));
        let mut a = AuditLog::new();
        a.set_status(AuditLogStatus::On);
        a.set_log(&first);
        a.init().unwrap();
        a.set_log(&second);
        a.init().unwrap();
        use crate::utils::shared_files::SharedFile;
        assert!(SharedFile::is_open(&second));
        assert!(!SharedFile::is_open(&first));
        drop(a);
        assert!(!SharedFile::is_open(&second));
    }

    #[test]
    fn writer_keeps_its_files_open() {
        let d = temp_dir("refcount");
        let log = p(&d, "a.log");
        let mut a = AuditLog::new();
        a.set_status(AuditLogStatus::On);
        a.set_log(&log);
        a.init().unwrap();
        // Re-initialising keeps the file open (new writer opened first).
        a.init().unwrap();
        use crate::utils::shared_files::SharedFile;
        assert!(SharedFile::is_open(&log));
        drop(a);
        assert!(!SharedFile::is_open(&log));
    }

    /// The time of the JSON entry: `time_stamp`, in UTC in ISO 8601,
    /// whatever the local time zone (C++ writes local time with `%c`).
    #[test]
    fn json_entry_has_the_time_in_utc_iso8601() {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.time_stamp = 1_700_000_000;
        let json = String::from_utf8(format::json(&t, Parts::A)).unwrap();
        assert!(json.contains("\"time_stamp\":\"2023-11-14T22:13:20Z\",\"server_id\":"), "{json}");
        assert!(!json.contains("\"time\":"), "{json}");
    }

    /// The JSON entry is valid UTF-8 whatever bytes the client and the
    /// backend sent: a byte that is not of a UTF-8 character is written
    /// `\xHH`, as the request headers have it. (The URI, the response
    /// headers, the response body and the data of a rule message were
    /// written as they were: a client could make the entry of its own
    /// request one that a JSON parser refuses.)
    #[test]
    fn the_json_entry_is_valid_utf8() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        let conf = "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
            SecRule ARGS:a \"@rx .\" \"id:1,phase:2,pass,log,msg:'m %{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'\"";
        rules.load(conf).unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/p\xff?a=q\xfe", b"POST", b"1.1");
        t.add_request_header(b"Host", b"h\xfd");
        t.add_request_header(b"Content-Type", b"text/plain");
        t.process_request_headers();
        t.append_request_body(b"b\xfc");
        t.process_request_body();
        t.add_response_header(b"X-R\xfb", b"r\xfa");
        t.process_response_headers(200, "HTTP 1.1");
        t.append_response_body("caf\u{e9} \u{5e9} b".as_bytes());
        t.append_response_body(b"\xf9");
        t.append_response_body(b"\xf9");
        t.process_response_body();
        t.process_logging();
        let entry = format::json(&t, Parts::all());
        let entry = String::from_utf8(entry).unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.as_bytes())));
        modsecurity_body::json::reader::parse_tree(entry.trim_end().as_bytes()).unwrap();
        // What is UTF-8 is written as it is.
        for part in
            [r#""uri":"/p\\xff?a=q\\xfe""#, "\"body\":\"caf\u{e9} \u{5e9} b\\\\xf9\\\\xf9\"", r#""X-R\\xfb":"r\\xfa""#]
        {
            assert!(entry.contains(part), "{part}: {entry}");
        }
    }

    /// A header that occurs more than once is one key of the JSON audit
    /// log, where the first of them was: its values in the order they
    /// came, joined by `, ` (RFC 9110, section 5.3), under the name as it
    /// was first written; the values of `Set-Cookie`, which cannot be
    /// combined, are an array. The values are hidden one by one. (Each
    /// occurrence was a key of its own: an object with duplicate keys,
    /// which most JSON parsers refuse or read as the last value only;
    /// owasp-modsecurity/ModSecurity#2777, #3368, ModSecurity-nginx#230.)
    #[test]
    fn repeated_headers_are_one_key_of_the_json_entry() {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules.load("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,sanitiseRequestHeader:X-Token\"").unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        for (name, value) in [
            ("Host", "example.com"),
            ("Accept", "text/html"),
            ("X-Token", "one"),
            ("accept", "text/plain"),
            ("Cookie", "a=1"),
            ("ACCEPT", "*/*"),
            ("X-Token", "three"),
        ] {
            t.add_request_header(name.as_bytes(), value.as_bytes());
        }
        t.process_request_headers();
        for (name, value) in [
            ("Server", "a"),
            ("Set-Cookie", "a=1; Path=/"),
            ("Content-Type", "text/html"),
            ("set-cookie", "b=2"),
            ("Server", "b"),
            ("Set-Cookie", "c=3"),
            ("Vary", "Accept"),
        ] {
            t.add_response_header(name.as_bytes(), value.as_bytes());
        }
        t.process_response_headers(200, "HTTP 1.1");
        let json = String::from_utf8(format::json(&t, Parts::B | Parts::F)).unwrap();
        let headers = |of: &str| {
            let after = &json[json.find(&format!("\"{of}\":{{")).unwrap()..];
            let start = after.find("\"headers\":").unwrap() + 10;
            after[start..start + after[start..].find('}').unwrap() + 1].to_string()
        };
        assert_eq!(
            headers("request"),
            r#"{"Host":"example.com","Accept":"text/html, text/plain, */*","X-Token":"***, *****","Cookie":"a=1"}"#
        );
        assert_eq!(
            headers("response"),
            r#"{"Server":"a, b","Set-Cookie":["a=1; Path=/","b=2","c=3"],"Content-Type":"text/html","Vary":"Accept"}"#
        );

        // The native format writes a line for each, as they came.
        let native = String::from_utf8(format::native(&t, Parts::B | Parts::F, "-z--", "")).unwrap();
        assert_eq!(native.to_lowercase().matches("accept: ").count(), 3, "{native}");
        assert_eq!(native.to_lowercase().matches("set-cookie: ").count(), 3, "{native}");
    }
}
