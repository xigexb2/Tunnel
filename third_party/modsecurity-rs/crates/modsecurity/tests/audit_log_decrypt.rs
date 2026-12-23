//! `modsec-audit-decrypt` on a serial JSON audit log written with
//! encrypted parts (`SecAuditLogEncryptedParts`).
#![cfg(feature = "audit-log-encryption")]

use std::path::PathBuf;
use std::process::Command;

use modsecurity::{ModSecurity, RulesBuilder, Transaction};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/audit-log-encryption/");

fn work_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("msrs-audit-decrypt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Two logged requests (one of them with a password in its body) and a
/// line that is not encrypted: the decrypted log has every value back, the
/// other line as it was.
#[test]
fn decrypts_a_serial_log() {
    let dir = work_dir();
    let log = dir.join("audit.log");
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine On
SecRequestBodyAccess On
SecAuditEngine On
SecAuditLogParts ABCFHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog {log}
SecAuditLogEncryptionKey {DATA}x25519-public.pem
SecAuditLogEncryptedParts BCH
SecRule ARGS:password \"@rx .\" \"id:1,phase:2,pass,log,logdata:'%{{MATCHED_VAR}}'\"",
            log = log.display()
        ))
        .unwrap();
    let rules = rules.build();
    for body in ["password=hunter2", "password=swordfish"] {
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
        t.process_uri(b"/login?token=secret-token", b"POST", b"1.1");
        t.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
        t.process_request_headers();
        t.append_request_body(body.as_bytes());
        t.process_request_body();
        t.process_response_headers(200, "HTTP 1.1");
        t.process_logging();
    }
    drop(rules);
    let mut written = std::fs::read_to_string(&log).unwrap();
    written.push_str("{\"transaction\":{\"unique_id\":\"clear\"}}\n");
    std::fs::write(&log, &written).unwrap();
    for secret in ["hunter2", "swordfish", "secret-token"] {
        assert!(!written.contains(secret), "{secret} in {written}");
    }

    let run = |key: &str| {
        Command::new(env!("CARGO_BIN_EXE_modsec-audit-decrypt"))
            .args(["-k", &format!("{DATA}{key}"), log.to_str().unwrap()])
            .output()
            .unwrap()
    };
    let out = run("x25519-private.pem");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let decrypted = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = decrypted.lines().collect();
    assert_eq!(lines.len(), 3, "{decrypted}");
    assert!(lines[0].contains(r#""body":"password=hunter2""#), "{}", lines[0]);
    assert!(lines[0].contains(r#""data":"hunter2""#), "{}", lines[0]);
    assert!(lines[1].contains(r#""body":"password=swordfish""#), "{}", lines[1]);
    assert!(lines[0].contains(r#""uri":"/login?token=secret-token""#), "{}", lines[0]);
    assert!(!decrypted.contains("\"encrypted\":{"), "{decrypted}");
    assert_eq!(lines[2], "{\"transaction\":{\"unique_id\":\"clear\"}}");

    // Another key: every encrypted line is reported and written as it is.
    let out = run("p256-private.pem");
    assert_eq!(out.status.code(), Some(1));
    let errors = String::from_utf8(out.stderr).unwrap();
    assert_eq!(errors.lines().count(), 2, "{errors}");
    assert!(errors.contains("audit.log:1: the entry was encrypted to the key 08765df7d7df1821"), "{errors}");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), written);
    std::fs::remove_dir_all(&dir).unwrap();
}
