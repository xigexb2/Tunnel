//! The HTTPS audit log writer: posts every entry, as JSON, to the URL
//! given by `SecAuditLog`.

use crate::audit_log::format;
use crate::audit_log::{AuditLog, Parts};
use crate::transaction::Transaction;
use crate::utils::https_client::{HttpsAgent, Request};

/// How long the post of an entry may take. The entry is sent by the
/// thread that served the request (the logging phase), which waits for
/// it: an entry that is not sent in this time is reported as not saved.
pub(super) const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Posts the entry, as JSON, with the connections of the writer's `agent`
/// (kept open from one entry to the next).
pub(super) fn write(
    agent: &HttpsAgent,
    audit: &AuditLog,
    transaction: &Transaction<'_>,
    parts: Parts,
) -> Result<(), String> {
    crate::ms_dbg!(transaction, 7, "Sending logs to: {}", audit.log());
    let entry = format::json(transaction, parts);
    agent.fetch(audit.log(), Request { key: None, body: Some((&entry, "application/json")) }).map(drop)
}

#[cfg(test)]
mod tests {
    use crate::instance::ModSecurity;
    use crate::test_support::rules_with_log;
    use crate::transaction::Transaction;

    /// An entry that could not be sent is reported in the debug log, as
    /// one that could not be written to a file is. (It used to be dropped
    /// without a word.)
    #[test]
    fn an_entry_that_is_not_sent_is_reported() {
        let (mut rules, log) = rules_with_log();
        // Nothing listens on port 1.
        rules.load("SecAuditEngine On\nSecAuditLogType HTTPS\nSecAuditLog http://127.0.0.1:1/log\n").unwrap();
        let ms = ModSecurity::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.process_logging();
        let text = log.text();
        assert!(text.contains("[1] Cannot save the audit log: "), "{text}");
        assert!(!text.contains("Request was relevant to be saved"), "{text}");
    }
}
