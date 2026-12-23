//! Audit log entries with encrypted parts (`SecAuditLogEncryptedParts`):
//! what is written in clear, what is sealed, and the logs of the rule
//! messages.

use super::encryption::{PrivateKey, decrypt_entry};
use super::{Parts, format};
use crate::instance::ModSecurity;
use crate::rules_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/audit-log-encryption/");

/// A rule that logs the password it matches, in `msg` and `logdata`.
const RULES: &str = "SecRuleEngine On
SecRequestBodyAccess On
SecAuditLogFormat JSON
SecRule ARGS:password \"@rx hunter\" \"id:1,phase:2,pass,log,msg:'Password %{MATCHED_VAR} seen',\
logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}',tag:'login'\"";

fn private_key(curve: &str) -> PrivateKey {
    PrivateKey::from_pem(&std::fs::read(format!("{DATA}{curve}-private.pem")).unwrap()).unwrap()
}

/// The rules, then `encryption` (loaded on its own, so that the rule's line
/// is the same with and without it).
fn rules(encryption: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(RULES).unwrap();
    rules.load(&encryption.replace("KEYS/", DATA)).unwrap();
    rules.build()
}

/// The login of `rules`: a secret in the query string, a cookie and the
/// body; the response sets a cookie.
fn login<'t>(ms: &'t ModSecurity, rules: &'t Rules) -> Transaction<'t> {
    let mut t = Transaction::with_id(ms, rules, "tx-login", None);
    t.time_stamp = 1_700_000_000;
    t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
    t.process_uri(b"/login?token=secret-token", b"POST", b"1.1");
    t.add_request_header(b"Host", b"example.com");
    t.add_request_header(b"Cookie", b"session=secret-cookie");
    t.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    t.process_request_headers();
    t.append_request_body(b"user=bob&password=hunter2");
    t.process_request_body();
    t.add_response_header(b"Set-Cookie", b"session=new-cookie");
    t.process_response_headers(200, "HTTP 1.1");
    t.process_logging();
    t
}

const SECRETS: [&str; 3] = ["secret-token", "secret-cookie", "hunter2"];

fn json(t: &Transaction<'_>, parts: &str) -> String {
    String::from_utf8(format::json(t, Parts::from_letters(parts))).unwrap()
}

/// With B, C and H encrypted: the request's headers, its body and its query
/// string are only in the sealed entry, and the messages are there with
/// their request data masked. The sealed entry is, byte for byte, the
/// entry written without encryption.
#[test]
fn the_encrypted_parts_are_only_in_the_sealed_entry() {
    let ms = ModSecurity::new();
    let encrypted = rules("SecAuditLogEncryptionKey KEYS/x25519-public.pem\nSecAuditLogEncryptedParts BCH");
    let t = login(&ms, &encrypted);
    let entry = json(&t, "ABCFHZ");
    for secret in SECRETS {
        assert!(!entry.contains(secret), "{secret} in {entry}");
    }
    assert!(entry.contains(r#""uri":"/login","headers":{"#) || entry.contains(r#""uri":"/login"}"#), "{entry}");
    assert!(!entry.contains(r#""body""#), "{entry}");
    // F is not encrypted.
    assert!(entry.contains("new-cookie"), "{entry}");
    assert!(entry.contains(r#""message":"Password [encrypted] seen""#), "{entry}");
    assert!(entry.contains(r#""data":"[encrypted]""#), "{entry}");
    assert!(entry.contains(r#""match":"[encrypted]","reference":"[encrypted]","ruleId":"1""#), "{entry}");
    assert!(entry.contains(r#""tags":["login"]"#), "{entry}");
    assert!(
        entry.contains(
            r#""encrypted":{"version":1,"key":"08765df7d7df1821","kem":"X25519","cipher":"AES-128-GCM","parts":"BCH","enc":""#
        ),
        "{entry}"
    );

    let plain_rules = rules("");
    let plain = json(&login(&ms, &plain_rules), "ABCFHZ");
    for secret in SECRETS {
        assert!(plain.contains(secret), "{secret} not in {plain}");
    }
    let decrypted = decrypt_entry(entry.as_bytes(), &private_key("x25519")).unwrap().unwrap();
    assert_eq!(String::from_utf8(decrypted).unwrap() + "\n", plain);
}

/// The error log line and the intervention's log follow part H: with H
/// encrypted, the request data of the message is masked there too.
#[test]
fn the_text_logs_follow_part_h() {
    let ms = ModSecurity::new();
    for (encryption, masked) in [
        ("SecAuditLogEncryptionKey KEYS/x25519-public.pem\nSecAuditLogEncryptedParts H", true),
        ("SecAuditLogEncryptionKey KEYS/x25519-public.pem\nSecAuditLogEncryptedParts BC", false),
        ("", false),
    ] {
        let rules = rules(encryption);
        let t = login(&ms, &rules);
        let line = t.outcome.rule_messages[0].error_log(&t);
        assert_eq!(!line.contains("hunter2"), masked, "{encryption}: {line}");
        if masked {
            assert!(line.contains("ModSecurity: Warning. [encrypted] [file "), "{line}");
            assert!(line.contains("[ref \"[encrypted]\"]"), "{line}");
            assert!(line.contains("[msg \"Password [encrypted] seen\"]"), "{line}");
            assert!(line.contains("[data \"[encrypted]\"]"), "{line}");
            assert!(line.contains("[tag \"login\"] "), "{line}");
            assert!(line.contains("[unique_id \"tx-login\"]"), "{line}");
        }
    }
}

/// The quotes of `msg` are escaped in a text log when its macros are
/// masked too.
#[test]
fn the_quotes_of_a_masked_message() {
    let mut rules = RulesBuilder::new();
    rules.load("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,log,msg:'a \\\"b\\\" %{REQUEST_METHOD}'\"").unwrap();
    rules.load("SecAuditLogEncryptedParts H").unwrap();
    let (ms, rules) = (ModSecurity::new(), rules.build());
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    let line = t.rule_messages()[0].log(&t, None);
    assert!(line.contains(r#"[msg "a \\x22b\\x22 [encrypted]"]"#), "{line}");
}

/// The match message is masked whole: the operator's parameter gives the
/// value away when the operator tests for one value (`@streq 1`), and is
/// request data when a macro made it; the variable's name is the client's.
/// The reference is masked too: it tells where the value is in the request
/// and how long it is.
#[test]
fn the_match_and_the_reference_are_masked_whole() {
    let ms = ModSecurity::new();
    // The entry and the error log lines: B too, as the values are in the
    // query string.
    let logged = |encryption: &str| {
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\nSecAuditLogFormat JSON\n\
                 SecRule ARGS:secret-pin \"@streq pin-4321\" \"id:1,phase:1,pass,log,msg:'PIN'\"\n\
                 SecRule ARGS:copy \"@streq %{ARGS.token}\" \"id:2,phase:1,pass,log,msg:'Copy'\"\n\
                 SecRule ARGS_NAMES \"@rx ^secret-name$\" \"id:3,phase:1,pass,log,msg:'Name'\"",
            )
            .unwrap();
        rules.load(&encryption.replace("KEYS/", DATA)).unwrap();
        let rules = rules.build();
        let mut t = Transaction::with_id(&ms, &rules, "tx-masked", None);
        t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
        t.process_uri(b"/?secret-pin=pin-4321&token=secret-token&copy=secret-token&secret-name=1", b"GET", b"1.1");
        t.process_request_headers();
        t.process_logging();
        assert_eq!(t.outcome.rule_messages.len(), 3);
        let lines: Vec<String> = t.outcome.rule_messages.iter().map(|m| m.error_log(&t)).collect();
        (json(&t, "ABHZ"), lines.join("\n"))
    };
    let (entry, lines) = logged("SecAuditLogEncryptionKey KEYS/x25519-public.pem\nSecAuditLogEncryptedParts BH");
    let (plain_entry, plain_lines) = logged("");
    // None of them can be in the sealed entry by chance: each has a
    // character that is not in base64.
    for secret in ["pin-4321", "secret-token", "secret-name", "secret-pin", "v17,8"] {
        assert!(!entry.contains(secret), "{secret} in {entry}");
        assert!(!lines.contains(secret), "{secret} in {lines}");
        assert!(plain_entry.contains(secret), "{secret} not in {plain_entry}");
        assert!(plain_lines.contains(secret), "{secret} not in {plain_lines}");
    }
    for id in ["1", "2", "3"] {
        assert!(
            entry.contains(&format!(r#""match":"[encrypted]","reference":"[encrypted]","ruleId":"{id}""#)),
            "{entry}"
        );
    }
}

/// The cipher of `SecAuditLogEncryptionCipher`, and a P-256 key.
#[test]
fn cipher_and_curve() {
    let ms = ModSecurity::new();
    let rules = rules(
        "SecAuditLogEncryptionKey KEYS/p256-public.pem\nSecAuditLogEncryptedParts C\n\
         SecAuditLogEncryptionCipher ChaCha20-Poly1305",
    );
    let entry = json(&login(&ms, &rules), "ACZ");
    assert!(entry.contains(r#""kem":"P-256","cipher":"ChaCha20-Poly1305","parts":"C""#), "{entry}");
    let decrypted = String::from_utf8(decrypt_entry(entry.as_bytes(), &private_key("p256")).unwrap().unwrap()).unwrap();
    assert!(decrypted.contains(r#""body":"user=bob&password=hunter2""#), "{decrypted}");
    // Parts that are not logged are not encrypted: nothing to seal.
    let entry = json(&login(&ms, &rules), "ABZ");
    assert!(!entry.contains("encrypted"), "{entry}");
}

/// A part to encrypt is never written in clear: without a key, and in the
/// native format, the entry leaves it out.
#[test]
fn encrypted_parts_are_left_out_when_they_cannot_be_encrypted() {
    let ms = ModSecurity::new();
    let rules = rules("SecAuditLogEncryptedParts BCH");
    let t = login(&ms, &rules);
    let entry = json(&t, "ABCFHZ");
    for secret in SECRETS {
        assert!(!entry.contains(secret), "{secret} in {entry}");
    }
    assert!(!entry.contains("encrypted\":{"), "{entry}");
    assert!(entry.contains(r#""data":"[encrypted]""#), "{entry}");

    let rules = {
        let mut rules = RulesBuilder::new();
        rules.load(&RULES.replace("SecAuditLogFormat JSON", "SecAuditLogFormat Native")).unwrap();
        rules.load(&format!("SecAuditLogEncryptionKey {DATA}x25519-public.pem\nSecAuditLogEncryptedParts BC")).unwrap();
        rules
    };
    let rules = rules.build();
    let t = login(&ms, &rules);
    let native =
        String::from_utf8(format::entry(&rules.properties.audit_log, &t, Parts::from_letters("ABCFHZ"))).unwrap();
    for secret in ["secret-token", "secret-cookie"] {
        assert!(!native.contains(secret), "{secret} in {native}");
    }
    assert!(!native.contains("-B--") && !native.contains("-C--") && native.contains("-F--"), "{native}");
}

/// C and I are both the request body: encrypting one of them encrypts the
/// other, whichever of the two is written.
#[test]
fn the_request_body_parts_are_encrypted_together() {
    let ms = ModSecurity::new();
    for (encrypted, logged) in [("I", "ACHZ"), ("C", "AIHZ"), ("I", "ACIHZ")] {
        let rules =
            rules(&format!("SecAuditLogEncryptionKey KEYS/x25519-public.pem\nSecAuditLogEncryptedParts {encrypted}"));
        let entry = json(&login(&ms, &rules), logged);
        assert!(!entry.contains("user=bob"), "{encrypted} of {logged}: {entry}");
        assert!(!entry.contains(r#""body""#), "{encrypted} of {logged}: {entry}");
    }
    let rules = {
        let mut rules = RulesBuilder::new();
        rules.load(&RULES.replace("SecAuditLogFormat JSON", "SecAuditLogFormat Native")).unwrap();
        rules.load("SecAuditLogEncryptedParts I").unwrap();
        rules
    };
    let rules = rules.build();
    let t = login(&ms, &rules);
    let native = String::from_utf8(format::entry(&rules.properties.audit_log, &t, Parts::from_letters("ACZ"))).unwrap();
    assert!(!native.contains("-C--"), "{native}");
}

/// The query string follows part B when part B is not among the parts
/// that are logged too: the URI is written in every entry. (It was in
/// clear then: `SecAuditLogEncryptedParts B` with the parts `AFHZ`.)
#[test]
fn the_query_string_follows_part_b_when_b_is_not_logged() {
    let ms = ModSecurity::new();
    let key = "SecAuditLogEncryptionKey KEYS/x25519-public.pem\n";
    for (encrypted, hidden) in [("B", true), ("BC", true), ("C", false)] {
        let rules = rules(&format!("{key}SecAuditLogEncryptedParts {encrypted}"));
        let t = login(&ms, &rules);
        // Without part B, with a part that is encrypted (C) and without.
        for parts in ["AFHZ", "ACFHZ"] {
            let entry = json(&t, parts);
            assert_eq!(!entry.contains("secret-token"), hidden, "{encrypted} {parts}: {entry}");
            let uri = if hidden { "\"uri\":\"/login\"" } else { "\"uri\":\"/login?token=secret-token\"" };
            assert!(entry.contains(uri), "{encrypted} {parts}: {entry}");
        }
    }
}

/// The index line of a Concurrent log takes the referer, the user agent,
/// the user and the query string from part B.
#[test]
fn the_index_line_follows_part_b() {
    let ms = ModSecurity::new();
    for (encryption, hidden) in
        [("SecAuditLogEncryptionKey KEYS/x25519-public.pem\nSecAuditLogEncryptedParts B", true), ("", false)]
    {
        let rules = rules(encryption);
        let mut t = Transaction::with_id(&ms, &rules, "tx", None);
        t.process_uri(b"/a?token=secret-token", b"GET", b"1.1");
        t.add_request_header(b"Host", b"example.com");
        t.add_request_header(b"Referer", b"https://secret-referer/");
        t.add_request_header(b"User-Agent", b"secret-agent");
        t.add_request_header(b"Authorization", b"Basic c2VjcmV0LXVzZXI6cHc=");
        t.process_request_headers();
        let line = String::from_utf8(format::native_index_line(&t, "f", 1, "m")).unwrap();
        for secret in ["secret-token", "secret-referer", "secret-agent", "secret-user"] {
            assert_eq!(!line.contains(secret), hidden, "{secret}: {line}");
        }
        assert!(line.starts_with("example.com "), "{line}");
        if hidden {
            assert!(line.contains(" - [") && line.contains("\"GET /a HTTP/1.1\""), "{line}");
        }
    }
}

/// The key may come from another configuration than the parts (nginx: the
/// key in the `http` block, the parts in a `location`).
#[test]
fn key_and_parts_merged_from_two_configurations() {
    let ms = ModSecurity::new();
    let mut parent = RulesBuilder::new();
    parent.load(&format!("SecAuditLogEncryptionKey {DATA}x25519-public.pem")).unwrap();
    let mut child = rules("SecAuditLogEncryptedParts C").into_builder();
    child.merge(&parent.build()).unwrap();
    let child = child.build();
    let entry = json(&login(&ms, &child), "ACZ");
    assert!(entry.contains(r#""key":"08765df7d7df1821""#), "{entry}");
    assert!(!entry.contains("hunter2"), "{entry}");
}

#[test]
fn configuration_errors() {
    let error = |conf: &str| {
        let mut rules = RulesBuilder::new();
        rules.load(&conf.replace("KEYS/", DATA)).unwrap_err();
        rules.parser_error()
    };
    assert!(error("SecAuditLogEncryptedParts ABC").contains("parts A and Z cannot be encrypted"));
    assert!(error("SecAuditLogEncryptedParts \"BCZ\"").contains("parts A and Z cannot be encrypted"));
    assert!(error("SecAuditLogEncryptionCipher AES-192-GCM").contains("Invalid value for SecAuditLogEncryptionCipher"));
    assert!(error("SecAuditLogEncryptionKey KEYS/missing.pem").contains("Not able to open file"));
    let ed25519 = error("SecAuditLogEncryptionKey KEYS/ed25519-public.pem");
    assert!(ed25519.contains("the key is neither an X25519 nor a P-256 key"), "{ed25519}");
    let private = error("SecAuditLogEncryptionKey KEYS/x25519-private.pem");
    assert!(private.contains("a PEM \"PRIVATE KEY\", not a \"PUBLIC KEY\""), "{private}");
}
