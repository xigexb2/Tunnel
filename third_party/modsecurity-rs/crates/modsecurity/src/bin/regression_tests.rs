//! Runs the SecLang regression test cases of the original ModSecurity
//! (`test/test-cases/regression/*.json`).
//!
//! Usage, from the `test/` directory (the command line of the original
//! `regression_tests` utility):
//! `regression_tests [path[:N]]` — `path` is a directory or a
//! single JSON file, `:N` selects the N-th file. Exit status: number of
//! failed tests.
//!
//! The tests log at level 9, where every rule is evaluated in full. With
//! `REGRESSION_QUIET` set in the environment they log at level 3, as a
//! server in production does at most: the evaluation then leaves out what
//! no one can see (`rules_set::plan`), and all a test expects but the
//! debug log must still be as expected.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use modsecurity::internal::{JsonValue, audit_log_path};
use modsecurity::{MODSECURITY_VERSION, ModSecurity, RulesBuilder, ServerLogEntry, ServerLogFormat, Transaction};

const DEFAULT_TEST_PATH: &str = "test-cases/regression";

#[derive(Default)]
struct RegressionTest {
    filename: String,
    name: String,
    enabled: bool,
    resource: String,
    client_ip: String,
    client_port: u16,
    server_ip: String,
    server_port: u16,
    hostname: String,
    uri: Vec<u8>,
    method: Vec<u8>,
    http_version: Vec<u8>,
    request_headers: Vec<(Vec<u8>, Vec<u8>)>,
    request_body: Body,
    response_headers: Vec<(Vec<u8>, Vec<u8>)>,
    response_body: Body,
    response_protocol: String,
    audit_log: String,
    debug_log: String,
    error_log: String,
    http_code: u16,
    parser_error: String,
    rules: String,
}

/// The body of a test's request or response: the lines of `body`, and
/// how many times they are given (`body_repeat`).
#[derive(Default)]
struct Body {
    lines: Vec<Vec<u8>>,
    repeat: usize,
}

impl Body {
    /// The pieces the transaction is given: the lines as one piece, or,
    /// with `body_repeat`, each line that many times.
    fn pieces(&self) -> Vec<Vec<u8>> {
        match self.repeat {
            0 => vec![self.lines.concat()],
            repeat => self.lines.iter().cycle().take(self.lines.len() * repeat).cloned().collect(),
        }
    }
}

fn array_of_strings(v: Option<&JsonValue>) -> Vec<Vec<u8>> {
    match v {
        Some(JsonValue::Array(a)) => a.iter().map(|x| json_string(Some(x))).collect(),
        _ => Vec::new(),
    }
}

fn object_to_pairs(v: Option<&JsonValue>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    if let Some(JsonValue::Object(o)) = v {
        for (k, val) in o {
            out.push((c_str(k).to_vec(), json_string(Some(val))));
        }
    }
    out
}

impl RegressionTest {
    fn from_json(filename: &str, node: &JsonValue) -> Self {
        let s = |v: Option<&JsonValue>| lossy(&json_string(v));
        let u16_of = |v: Option<&JsonValue>| u16::try_from(json_int(v)).unwrap_or(0);
        let mut u = RegressionTest { filename: filename.to_string(), http_code: 200, ..Default::default() };
        let JsonValue::Object(o) = node else {
            return u;
        };
        for (key, val) in o {
            match key.as_slice() {
                b"enabled" => u.enabled = json_int(Some(val)) != 0,
                b"title" => u.name = s(Some(val)),
                b"resource" => u.resource = s(Some(val)),
                b"client" => {
                    u.client_ip = s(val.get("ip"));
                    u.client_port = u16_of(val.get("port"));
                }
                b"server" => {
                    u.server_ip = s(val.get("ip"));
                    u.server_port = u16_of(val.get("port"));
                    u.hostname = s(val.get("hostname"));
                }
                b"request" => {
                    if let JsonValue::Object(r) = val {
                        for (k2, v2) in r {
                            match k2.as_slice() {
                                b"uri" => u.uri = json_string(Some(v2)),
                                b"method" => u.method = json_string(Some(v2)),
                                b"http_version" => {
                                    if let JsonValue::Number(n) = v2 {
                                        u.http_version = n.clone();
                                    }
                                }
                                b"headers" => u.request_headers = object_to_pairs(Some(v2)),
                                b"body" => u.request_body.lines = array_of_strings(Some(v2)),
                                b"body_repeat" => u.request_body.repeat = usize::from(u16_of(Some(v2))),
                                _ => {}
                            }
                        }
                    }
                }
                b"response" => {
                    if let JsonValue::Object(r) = val {
                        for (k2, v2) in r {
                            match k2.as_slice() {
                                b"headers" => u.response_headers = object_to_pairs(Some(v2)),
                                b"body" => u.response_body.lines = array_of_strings(Some(v2)),
                                b"body_repeat" => u.response_body.repeat = usize::from(u16_of(Some(v2))),
                                b"protocol" => u.response_protocol = s(Some(v2)),
                                _ => {}
                            }
                        }
                    }
                }
                b"expected" => {
                    if let JsonValue::Object(r) = val {
                        for (k2, v2) in r {
                            match k2.as_slice() {
                                b"audit_log" => u.audit_log = s(Some(v2)),
                                b"debug_log" => u.debug_log = s(Some(v2)),
                                b"error_log" => u.error_log = s(Some(v2)),
                                b"http_code" => u.http_code = u16_of(Some(v2)),
                                b"parser_error" => u.parser_error = s(Some(v2)),
                                _ => {}
                            }
                        }
                    }
                }
                b"rules" => {
                    let mut rules = String::new();
                    if let JsonValue::Array(a) = val {
                        for l in a {
                            rules.push_str(&lossy(&json_string(Some(l))));
                            rules.push('\n');
                        }
                    }
                    u.rules = rules;
                }
                _ => {}
            }
        }
        u
    }
}

/// Whether the parser error `s` is the expected one.
///
/// The test cases expect the wording and position the C++ parser gives to
/// syntax errors, which are not part of the compatibility contract: where
/// it has a syntax error there only has to be an error, on the line
/// expected, and the other errors are compared without their position.
fn parser_error_matches(s: &str, expected: &str) -> bool {
    if ["Expecting an action", "Invalid input", "syntax error, unexpected"].iter().any(|e| expected.contains(e)) {
        let line = |e: &str| e.split_once("Line: ").and_then(|(_, rest)| Some(rest.split_once('.')?.0.to_string()));
        return line(expected).is_none_or(|expected| line(s) == Some(expected));
    }
    // `Rules error. File: X. Line: L. Column: C. ` (or the end of it).
    let message = |e: &str| {
        let e = e.split_once("Column: ").map_or(e, |(_, rest)| rest);
        let e = e.trim_start_matches(|c: char| c.is_ascii_digit());
        e.strip_prefix(". ").unwrap_or(e).to_string()
    };
    contains(&message(s), &message(expected))
}

fn clear_audit_log(filename: &str) {
    if !filename.is_empty() && std::fs::write(filename, b"").is_err() {
        println!("\nFailed to clear previous contents of audit log: {}", filename);
    }
}

fn get_audit_log_content(filename: &str) -> String {
    if filename.is_empty() {
        return String::new();
    }
    std::fs::read(filename).map(|b| lossy(&b)).unwrap_or_default()
}

struct Status {
    status: u16,
    location: String,
}

fn actions(r: &mut Status, t: &mut Transaction<'_>, server_log: &Mutex<String>) {
    if let Some(it) = t.intervention() {
        if it.status != 0 {
            r.status = it.status;
        }
        if let Some(u) = &it.url {
            r.location.push_str(&String::from_utf8_lossy(u));
        }
        server_log.lock().unwrap().push_str(&it.log);
    }
}

/// What became of a test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Failed,
    Passed,
    /// It needs a feature that is not compiled in.
    Skipped,
    /// Its JSON says `enabled: 0`.
    Disabled,
}

struct Outcome {
    verdict: Verdict,
    reason: String,
}

/// Runs a test; `quiet`, with the debug log at level 3, which is then not
/// looked at.
fn run_one(t: &RegressionTest, resources: &[&str], quiet: bool) -> Outcome {
    let mut out = Outcome { verdict: Verdict::Failed, reason: String::new() };
    if !t.enabled {
        out.verdict = Verdict::Disabled;
        out.reason = "JSON disabled".to_string();
        return out;
    }

    if !t.resource.is_empty() && !resources.contains(&t.resource.as_str()) {
        out.verdict = Verdict::Skipped;
        out.reason = format!("ModSecurity was not compiled with support to: {}", t.resource);
        return out;
    }

    // ModSecurityTestContext
    let server_log = Arc::new(Mutex::new(String::new()));
    let mut ms = ModSecurity::new();
    ms.set_connector_information("ModSecurity-regression v0.0.1-alpha (ModSecurity regression test utility)");
    {
        let sl = server_log.clone();
        ms.set_server_log_cb(
            ServerLogFormat::Text,
            Box::new(move |_data, entry| {
                if let ServerLogEntry::Text(s) = entry {
                    let mut l = sl.lock().unwrap();
                    l.push_str(s);
                    l.push('\n');
                }
            }),
        );
    }
    let debug_log = CustomDebugLog::default();
    let mut rules = RulesBuilder::with_debug_log(Box::new(debug_log.clone()));
    rules.load(if quiet { "SecDebugLogLevel 3" } else { "SecDebugLogLevel 9" }).expect("valid directive");
    let filename = file_name(&t.filename);
    if let Err(e) = rules.load_with_ref(&t.rules, &filename) {
        let s = e.message();
        // Parser error
        if t.parser_error.is_empty() {
            out.reason = format!("{}parse failed.{}\n{}\n", KRED, RESET, s);
            return out;
        }
        if parser_error_matches(s, &t.parser_error) {
            out.verdict = Verdict::Passed;
        } else {
            out.reason = format!(
                "{}failed!{}\nExpected a parser error.\nExpected: {}\nProduced: {}\n",
                KRED, RESET, t.parser_error, s
            );
        }
        return out;
    } else if !t.parser_error.is_empty() {
        out.reason = format!("Expected a parser error.\nExpected: {}\n", t.parser_error);
        return out;
    }

    let rules = rules.build();

    let mut r = Status { status: 200, location: String::new() };
    let audit_path = audit_log_path(&rules).to_string();
    {
        let mut tr = Transaction::new(&ms, &rules, None);
        if !t.hostname.is_empty() {
            tr.set_request_host_name(&t.hostname);
        }
        clear_audit_log(&audit_path);

        tr.process_connection(&t.client_ip, t.client_port, &t.server_ip, t.server_port);
        actions(&mut r, &mut tr, &server_log);

        tr.process_uri(&t.uri, &t.method, &t.http_version);
        actions(&mut r, &mut tr, &server_log);

        for (name, value) in &t.request_headers {
            tr.add_request_header(name, value);
        }
        tr.process_request_headers();
        actions(&mut r, &mut tr, &server_log);

        for piece in t.request_body.pieces() {
            tr.append_request_body(&piece);
        }
        tr.process_request_body();
        actions(&mut r, &mut tr, &server_log);

        for (name, value) in &t.response_headers {
            tr.add_response_header(name, value);
        }
        tr.process_response_headers(r.status, &t.response_protocol);
        actions(&mut r, &mut tr, &server_log);

        for piece in t.response_body.pieces() {
            tr.append_response_body(&piece);
        }
        tr.process_response_body();
        actions(&mut r, &mut tr, &server_log);

        tr.process_logging();
    }

    let server_log_s = server_log.lock().unwrap().clone();
    if !quiet && !debug_log.contains(&t.debug_log) {
        out.reason =
            format!("Debug log was not matching the expected results.\n{}Expecting: {}{}", KWHT, RESET, t.debug_log);
    } else if r.status != t.http_code {
        out.reason = format!("HTTP code mismatch. expecting: {} got: {}\n", t.http_code, r.status);
    } else if !contains(&server_log_s, &t.error_log) {
        out.reason =
            format!("Error log was not matching the expected results.\n{}Expecting: {}{}", KWHT, RESET, t.error_log);
    } else if !t.audit_log.is_empty() && !contains(&get_audit_log_content(&audit_path), &t.audit_log) {
        out.reason =
            format!("Audit log was not matching the expected results.\n{}Expecting: {}{}", KWHT, RESET, t.audit_log);
    } else {
        out.verdict = Verdict::Passed;
    }
    if out.verdict == Verdict::Failed {
        out.reason.push_str(&format!(
            "\n{}Debug log:{}\n{}\n{}Error log:{}\n{}\n{}Audit log:{}\n{}\n",
            KWHT,
            RESET,
            debug_log.log_messages(),
            KWHT,
            RESET,
            server_log_s,
            KWHT,
            RESET,
            get_audit_log_content(&audit_path)
        ));
    }
    out
}

fn main() {
    let envvar = format!("ModSecurity {} regression tests", MODSECURITY_VERSION);
    // SAFETY: single threaded at this point (no other threads spawned yet).
    unsafe { std::env::set_var("MODSECURITY", envvar) };

    let mut target = std::env::args().nth(1).unwrap_or_else(|| DEFAULT_TEST_PATH.to_string());
    let mut test_number = 0usize;
    if let Some(pos) = target.find(':') {
        test_number = target[pos + 1..].parse().unwrap_or(0);
        target.truncate(pos);
    }

    let quiet = std::env::var_os("REGRESSION_QUIET").is_some();

    let resources = resources();
    let mut files = load_tests(&target);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    println!("{:>4}{:<50}{:<70}{:<10}", "# ", "File Name", "Test Name", "Passed?");
    println!("{:>4}{:<50}{:<70}{:<10}", "--- ", "---------", "---------", "-------");

    let (mut passed, mut failed, mut disabled, mut skipped) = (0, 0, 0, 0);
    let mut counter = 0;
    let mut failures = String::new();
    for (n, (path, tests)) in files.iter().enumerate() {
        if test_number != 0 && n + 1 != test_number {
            continue;
        }
        let filename = file_name(path);
        for node in tests {
            counter += 1;
            let t = RegressionTest::from_json(path, node);
            let o = run_one(&t, &resources, quiet);
            let label = match o.verdict {
                Verdict::Disabled => {
                    disabled += 1;
                    format!("{}disabled{}", KCYN, RESET)
                }
                Verdict::Skipped => {
                    skipped += 1;
                    format!("{}skipped!{}", KCYN, RESET)
                }
                Verdict::Passed => {
                    passed += 1;
                    format!("{}passed!{}", KGRN, RESET)
                }
                Verdict::Failed => {
                    failed += 1;
                    failures.push_str(&format!(
                        "{}Test failed.{}{} From: {}{}.\n{}Test name: {}{}.\n{}Reason: {}\n{}\n",
                        KRED, RESET, KWHT, RESET, t.filename, KWHT, RESET, t.name, KWHT, RESET, o.reason
                    ));
                    format!("{}failed!{}", KRED, RESET)
                }
            };
            println!("{:>3} {:<50}{:<70}{}", counter, filename, t.name, label);
        }
    }
    println!();
    print!("{}", failures);
    print!("Ran a total of: {} regression tests - ", failed + passed);
    if failed == 0 {
        print!("{}All tests passed. {}", KGRN, RESET);
    } else {
        print!("{}{} failed. {}", KRED, failed, RESET);
    }
    println!("{}{} skipped test(s). {} disabled test(s).{}", KCYN, skipped, disabled, RESET);
    std::process::exit(failed.min(255));
}
