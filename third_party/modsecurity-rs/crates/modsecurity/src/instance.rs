//! The engine instance ([`ModSecurity`]): its collections, server log
//! callback and connector information, and the version constants.

use std::any::Any;
use std::ffi::{CStr, CString};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::collection::{Collection, Persistent, StorageError};
use crate::rule::message::RuleMessage;
use crate::transaction::Transaction;

// The version of libmodsecurity this library says it is: the version of
// the crate, which `Cargo.toml` of the workspace has.
pub const MODSECURITY_MAJOR: &str = env!("CARGO_PKG_VERSION_MAJOR");
pub const MODSECURITY_MINOR: &str = env!("CARGO_PKG_VERSION_MINOR");
pub const MODSECURITY_PATCHLEVEL: &str = env!("CARGO_PKG_VERSION_PATCH");
pub const MODSECURITY_TAG_NUM: &str = "100";
pub const MODSECURITY_VERSION: &str = env!("CARGO_PKG_VERSION");

/// How the server log callback receives the message of a rule
/// ([`ModSecurity::set_server_log_cb`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerLogFormat {
    /// The text of the log entry.
    Text,
    /// The rule message itself.
    RuleMessage,
}

/// What the server log callback receives: the message of a rule, in the
/// [`ServerLogFormat`] the callback was set with, or the text of an entry
/// that is no rule's message.
pub enum ServerLogEntry<'m, 't> {
    Text(&'m str),
    RuleMessage(&'m RuleMessage<'m>, &'m Transaction<'t>),
}

/// The server log callback: called with the transaction's callback data
/// (given when the transaction was created) and the log entry.
pub type ModSecLogCb = Box<dyn Fn(Option<&(dyn Any + Send)>, ServerLogEntry<'_, '_>) + Send + Sync>;

/// The engine instance: persistent collections, connector information and
/// the server log callback. Shared (read-only) by all transactions.
pub struct ModSecurity {
    pub(crate) global_collection: Box<dyn Collection>,
    pub(crate) resource_collection: Box<dyn Collection>,
    pub(crate) ip_collection: Box<dyn Collection>,
    pub(crate) session_collection: Box<dyn Collection>,
    pub(crate) user_collection: Box<dyn Collection>,
    connector: String,
    /// NUL terminated for `msc_who_am_i`.
    whoami: OnceLock<CString>,
    log_cb: Option<(ModSecLogCb, ServerLogFormat)>,
    storage_failures: Mutex<FailureReports>,
    audit_log_failures: Mutex<FailureReports>,
    challenges_not_offered: Mutex<FailureReports>,
}

/// When the failures of one kind (the persistent collections' storage, the
/// audit log) are reported: the first one, then at most one per
/// [`FailureReports::INTERVAL`] (what fails, fails for every request),
/// saying how many were not reported in between.
#[derive(Debug, Default)]
struct FailureReports {
    last_report: Option<Instant>,
    not_reported: u64,
}

impl FailureReports {
    const INTERVAL: Duration = Duration::from_secs(60);

    /// Whether the failure that happened at `now` is reported, and if so
    /// how many before it were not.
    fn report_at(&mut self, now: Instant) -> Option<u64> {
        if self.last_report.is_some_and(|last| now.saturating_duration_since(last) < Self::INTERVAL) {
            self.not_reported += 1;
            return None;
        }
        self.last_report = Some(now);
        Some(std::mem::take(&mut self.not_reported))
    }
}

impl Default for ModSecurity {
    fn default() -> Self {
        Self::new()
    }
}

/// A persistent collection, in the backend the build chose: redb, else
/// LMDB, else the memory of the process.
fn new_collection(name: &str) -> Box<dyn Collection> {
    #[cfg(feature = "redb")]
    {
        Box::new(crate::collection::backend::redb::Redb::new(name))
    }
    #[cfg(all(feature = "lmdb", not(feature = "redb")))]
    {
        Box::new(crate::collection::backend::lmdb::Lmdb::new(name))
    }
    #[cfg(not(any(feature = "lmdb", feature = "redb")))]
    {
        Box::new(crate::collection::backend::in_memory_per_process::InMemoryPerProcess::new(name))
    }
}

impl ModSecurity {
    pub fn new() -> Self {
        // Computed once per process, here and not by the first transaction.
        crate::server_id::server_id();
        // libxml2 is set up once per process (nothing to do without it).
        modsecurity_body::xml::init_parser();
        ModSecurity {
            global_collection: new_collection("GLOBAL"),
            resource_collection: new_collection("RESOURCE"),
            ip_collection: new_collection("IP"),
            session_collection: new_collection("SESSION"),
            user_collection: new_collection("USER"),
            connector: String::new(),
            whoami: OnceLock::new(),
            log_cb: None,
            storage_failures: Mutex::default(),
            audit_log_failures: Mutex::default(),
            challenges_not_offered: Mutex::default(),
        }
    }

    /// The library version and platform, e.g.
    /// `ModSecurity v3.0.18 (Linux)`.
    pub fn who_am_i(&self) -> &str {
        // ASCII: the conversion cannot fail.
        self.who_am_i_c().to_str().unwrap_or_default()
    }

    /// The storage of a persistent collection.
    pub(crate) fn collection(&self, collection: Persistent) -> &dyn Collection {
        match collection {
            Persistent::Global => self.global_collection.as_ref(),
            Persistent::Ip => self.ip_collection.as_ref(),
            Persistent::Resource => self.resource_collection.as_ref(),
            Persistent::Session => self.session_collection.as_ref(),
            Persistent::User => self.user_collection.as_ref(),
        }
    }

    /// [`who_am_i`](Self::who_am_i) as a C string (`msc_who_am_i`), which
    /// lives as long as the instance.
    pub fn who_am_i_c(&self) -> &CStr {
        self.whoami.get_or_init(|| {
            let platform = if cfg!(target_os = "aix") {
                "AIX"
            } else if cfg!(target_os = "linux") {
                "Linux"
            } else if cfg!(target_os = "openbsd") {
                "OpenBSD"
            } else if cfg!(target_os = "solaris") {
                "Solaris"
            } else if cfg!(target_os = "macos") {
                "MacOSX"
            } else if cfg!(target_os = "freebsd") {
                "FreeBSD"
            } else if cfg!(target_os = "dragonfly") {
                "DragonFlyBSD"
            } else if cfg!(target_os = "netbsd") {
                "NetBSD"
            } else if cfg!(target_os = "windows") {
                "Windows"
            } else {
                "Unknown platform"
            };
            CString::new(format!("ModSecurity v{} ({})", MODSECURITY_VERSION, platform)).unwrap_or_default()
        })
    }

    pub fn set_connector_information(&mut self, connector: &str) {
        self.connector = connector.to_string();
    }

    pub fn connector_information(&self) -> &str {
        &self.connector
    }

    /// Sets the server log callback, which receives the messages of the
    /// rules in `format`. Entries that are no rule's message (a failure of
    /// the persistent collections' storage) are text in either case.
    pub fn set_server_log_cb(&mut self, format: ServerLogFormat, cb: ModSecLogCb) {
        self.log_cb = Some((cb, format));
    }

    /// Removes the server log callback: rule messages are only in the audit
    /// log and in [`Transaction::rule_messages`] from then on.
    pub fn remove_server_log_cb(&mut self) {
        self.log_cb = None;
    }

    /// Reports a failure of the persistent collections' storage to the
    /// server log: nothing was stored or found, and the rules went on
    /// without it.
    pub(crate) fn report_storage_failure(&self, data: Option<&(dyn Any + Send)>, error: &StorageError) {
        self.report_failure(
            &self.storage_failures,
            data,
            format_args!("The persistent collections cannot be used: {error}"),
        );
    }

    /// Reports to the server log that a transaction was not written to the
    /// audit log (a full disk, a log server that does not answer).
    pub(crate) fn report_audit_log_failure(&self, data: Option<&(dyn Any + Send)>, error: &str) {
        self.report_failure(&self.audit_log_failures, data, format_args!("The audit log cannot be written: {error}"));
    }

    /// Reports to the server log that a rule asked for an interactive
    /// challenge, which the connector does not offer: no client can pass
    /// it.
    pub(crate) fn report_challenge_not_offered(&self, data: Option<&(dyn Any + Send)>) {
        self.report_failure(
            &self.challenges_not_offered,
            data,
            format_args!(
                "A rule asks for an interactive challenge (challenge:interactive), and there is no challenge \
                 provider here (modsecurity_challenge_provider in nginx): no client can pass it"
            ),
        );
    }

    /// Writes a warning about a failure to the server log, at most one a
    /// minute for its kind, see [`FailureReports`]. It is text whatever the
    /// format of the callback: it is no rule's message.
    fn report_failure(
        &self,
        reports: &Mutex<FailureReports>,
        data: Option<&(dyn Any + Send)>,
        what: std::fmt::Arguments<'_>,
    ) {
        let Some((cb, _)) = &self.log_cb else { return };
        let Some(not_reported) = reports.lock().unwrap_or_else(|e| e.into_inner()).report_at(Instant::now()) else {
            return;
        };
        let mut line = format!("ModSecurity: Warning. {what}");
        if not_reported > 0 {
            line.push_str(&format!(" ({not_reported} more failures since the last report)"));
        }
        cb(data, ServerLogEntry::Text(&line));
    }

    /// Sends a rule message to the server log callback, in the format it was
    /// set with. Without a callback there is no server log: the message is
    /// in the audit log and in [`Transaction::rule_messages`].
    pub(crate) fn server_log(&self, data: Option<&(dyn Any + Send)>, rm: &RuleMessage<'_>, t: &Transaction<'_>) {
        match &self.log_cb {
            Some((cb, ServerLogFormat::Text)) => cb(data, ServerLogEntry::Text(&rm.log(t, None))),
            Some((cb, ServerLogFormat::RuleMessage)) => cb(data, ServerLogEntry::RuleMessage(rm, t)),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RulesBuilder;
    use modsecurity_collections::KeyExclusions;
    use modsecurity_native::regex::Regex;
    use modsecurity_types::variable_value::VariableValue;
    use std::sync::Arc;

    /// The first failure is reported, then one a minute at most, with the
    /// number of those that were not.
    #[test]
    fn storage_failures_are_reported_once_a_minute() {
        let mut reports = FailureReports::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(reports.report_at(at(0)), Some(0));
        assert_eq!(reports.report_at(at(1)), None);
        assert_eq!(reports.report_at(at(59)), None);
        assert_eq!(reports.report_at(at(60)), Some(2));
        assert_eq!(reports.report_at(at(200)), Some(0));
        // A clock that goes back reports nothing until a minute after the
        // last report.
        assert_eq!(reports.report_at(at(100)), None);
        assert_eq!(reports.report_at(at(260)), Some(1));
    }

    /// A storage that fails whatever is asked of it.
    struct Broken;

    impl Collection for Broken {
        fn set(&self, _: &[u8], _: &[u8], _: Option<Duration>) -> Result<(), StorageError> {
            Err(StorageError::new("put", "the disk is full"))
        }
        fn update(
            &self,
            _: &[u8],
            _: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
            _: Option<Duration>,
        ) -> Result<Vec<u8>, StorageError> {
            Err(StorageError::new("put", "the disk is full"))
        }
        fn remove(&self, _: &[u8]) -> Result<(), StorageError> {
            Err(StorageError::new("del", "the disk is full"))
        }
        fn set_expiry(&self, _: &[u8], _: u64, _: Option<Duration>) -> Result<(), StorageError> {
            Err(StorageError::new("put", "the disk is full"))
        }
        fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            Err(StorageError::new("get", "the disk is full"))
        }
        fn resolve_key(&self, _: &[u8], _: &mut Vec<VariableValue>) -> Result<(), StorageError> {
            Err(StorageError::new("cursor", "the disk is full"))
        }
        fn resolve_names(
            &self,
            _: &[u8],
            _: Option<&Regex>,
            _: &mut Vec<VariableValue>,
            _: &KeyExclusions,
        ) -> Result<(), StorageError> {
            Err(StorageError::new("cursor", "the disk is full"))
        }
    }

    /// A storage that fails is reported in the server log (as text, once
    /// a minute, whatever the callback takes), and the rules go on without
    /// what it holds.
    #[test]
    fn a_storage_that_fails_is_in_the_server_log() {
        for format in [ServerLogFormat::Text, ServerLogFormat::RuleMessage] {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let mut ms = ModSecurity::new();
            ms.ip_collection = Box::new(Broken);
            let sink = seen.clone();
            ms.set_server_log_cb(
                format,
                Box::new(move |_, entry| {
                    if let ServerLogEntry::Text(text) = entry {
                        sink.lock().unwrap().push(text.to_string());
                    }
                }),
            );
            let mut rules = RulesBuilder::new();
            rules
                .load(
                    "SecRuleEngine On\n\
                     SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1\"\n\
                     SecRule &IP:hits \"@eq 0\" \"id:2,phase:1,deny,status:403\"\n",
                )
                .unwrap();
            let rules = rules.build();
            for _ in 0..3 {
                let mut t = Transaction::new(&ms, &rules, None);
                t.process_connection("192.0.2.1", 1, "127.0.0.1", 80);
                t.process_uri(b"/", b"GET", b"1.1");
                t.process_request_headers();
                assert_eq!(t.intervention().map(|it| it.status), Some(403));
            }
            let expected =
                ["ModSecurity: Warning. The persistent collections cannot be used: put failed (the disk is full)"];
            assert_eq!(*seen.lock().unwrap(), expected, "{format:?}");
        }
    }

    /// An audit log that cannot be written (here a full disk) is reported
    /// in the server log, once a minute: the entries are lost, and the
    /// requests go on.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_audit_log_that_fails_is_in_the_server_log() {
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
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\nSecAuditEngine On\nSecAuditLogType Serial\nSecAuditLog /dev/full\n\
                 SecAction \"id:1,phase:1,nolog,deny,status:403\"\n",
            )
            .unwrap();
        let rules = rules.build();
        for _ in 0..3 {
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_connection("192.0.2.1", 1, "127.0.0.1", 80);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            assert_eq!(t.intervention().map(|it| it.status), Some(403));
            t.process_logging();
        }
        let expected = [
            "ModSecurity: Warning. The audit log cannot be written: failed to write: /dev/full: No space left on device",
        ];
        assert_eq!(*seen.lock().unwrap(), expected);
    }

    /// The worker of [`the_collections_file_is_in_sec_data_dir`], in a
    /// process of its own (the directory is chosen once per process): with
    /// `SecDataDir` from the environment, a counter is stored and read
    /// back, or the server log says why not.
    #[cfg(any(feature = "lmdb", feature = "redb"))]
    #[test]
    #[ignore = "a worker process of the_collections_file_is_in_sec_data_dir"]
    fn data_dir_worker() {
        let Ok(dir) = std::env::var("MSRS_DATA_DIR") else { return };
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
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\nSecDataDir {dir}\n\
                 SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{{REMOTE_ADDR}}\"\n\
                 SecAction \"id:3,phase:1,nolog,pass,setvar:ip.hits=+1\"\n\
                 SecRule IP:hits \"@ge 2\" \"id:2,phase:1,deny,status:403\"\n"
            ))
            .unwrap();
        let rules = rules.build();
        let statuses: Vec<_> = (0..2)
            .map(|_| {
                let mut t = Transaction::new(&ms, &rules, None);
                t.process_connection(&format!("192.0.2.{}", std::process::id() % 250), 1, "127.0.0.1", 80);
                t.process_uri(b"/", b"GET", b"1.1");
                t.process_request_headers();
                t.intervention().map(|it| it.status)
            })
            .collect();
        println!("{statuses:?} {:?}", seen.lock().unwrap());
        if std::env::var("MSRS_DATA_DIR_EXPECT").as_deref() == Ok("stored") {
            assert_eq!(statuses, [None, Some(403)]);
            assert_eq!(*seen.lock().unwrap(), Vec::<String>::new());
        } else {
            assert_eq!(statuses, [None, None]);
            let name =
                if cfg!(feature = "redb") { "modsec-shared-collections.redb" } else { "modsec-shared-collections" };
            let logged = seen.lock().unwrap().clone();
            assert_eq!(logged.len(), 1, "{logged:?}");
            let expected = format!("The persistent collections cannot be used: open failed ({dir}/{name}: ");
            assert!(logged[0].contains(&expected), "{logged:?}");
        }
    }

    /// The file of the persistent collections is in the directory of
    /// `SecDataDir`; one that cannot be made there is in the server log.
    #[cfg(any(feature = "lmdb", feature = "redb"))]
    #[test]
    fn the_collections_file_is_in_sec_data_dir() {
        let dir = std::env::temp_dir().join(format!("msrs-data-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing");
        for (data_dir, expect) in [(&dir, "stored"), (&missing, "error")] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "instance::tests::data_dir_worker", "--ignored", "--nocapture"])
                .env("MSRS_DATA_DIR", data_dir)
                .env("MSRS_DATA_DIR_EXPECT", expect)
                .output()
                .unwrap();
            assert!(output.status.success(), "{expect}: {}", String::from_utf8_lossy(&output.stdout));
        }
        let name = if cfg!(feature = "redb") { "modsec-shared-collections.redb" } else { "modsec-shared-collections" };
        assert!(dir.join(name).exists());
        assert!(!missing.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
