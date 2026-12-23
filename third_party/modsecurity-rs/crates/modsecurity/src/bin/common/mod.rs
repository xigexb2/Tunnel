//! Shared by the regression and unit test utilities: test file loading,
//! the custom debug log and helpers.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use modsecurity::DebugLog;
use modsecurity::internal::{JsonValue, parse_tree};

pub const RESET: &str = "\x1B[0m";
pub const KRED: &str = "\x1B[31m";
pub const KGRN: &str = "\x1B[32m";
pub const KCYN: &str = "\x1B[36m";
pub const KWHT: &str = "\x1B[37m";

/// The optional features this build has, named like the `resource` field of
/// the test cases.
pub fn resources() -> Vec<&'static str> {
    // The regular expressions are PCRE2's, of a version (10.34 and later)
    // that has the assertions written with letters, `(*plb:...)`.
    let mut r = vec!["pcre2"];
    if cfg!(feature = "maxmind") {
        r.push("geoip-or-maxmind");
        r.push("maxmind");
    }
    if cfg!(feature = "https-client") {
        r.push("curl");
    }
    if cfg!(feature = "ssdeep") {
        r.push("ssdeep");
    }
    if cfg!(feature = "lua") {
        r.push("lua");
    }
    if cfg!(all(feature = "libxml2", not(windows))) {
        r.push("libxml2");
    }
    if cfg!(feature = "openapi") {
        r.push("openapi");
    }
    if cfg!(feature = "regex-dollar-endonly") {
        r.push("regex-dollar-endonly");
    }
    r
}

/// Loads every `*.json` file of `path` (or `path` itself if it is a file).
/// Each file holds an array of test objects.
pub fn load_tests(path: &str) -> Vec<(String, Vec<JsonValue>)> {
    let mut files = Vec::new();
    match std::fs::read_dir(path) {
        Ok(rd) => {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".json") {
                    files.push(format!("{}/{}", path, name));
                }
            }
        }
        Err(_) => {
            if std::path::Path::new(path).is_file() {
                files.push(path.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for f in files {
        let Ok(data) = std::fs::read(&f) else {
            println!("Problems loading from: {}", f);
            continue;
        };
        match parse_tree(&data) {
            Ok(JsonValue::Array(a)) => out.push((f, a)),
            Ok(v @ JsonValue::Object(_)) => out.push((f, vec![v])),
            _ => println!("Problems loading tests from: {}", f),
        }
    }
    out
}

/// `YAJL_GET_STRING`: the C string of a JSON string (truncated at NUL).
pub fn json_string(v: Option<&JsonValue>) -> Vec<u8> {
    match v {
        Some(JsonValue::String(s)) => c_str(s).to_vec(),
        _ => Vec::new(),
    }
}

/// `s` up to its first NUL, as a C string ends.
pub fn c_str(s: &[u8]) -> &[u8] {
    s.split(|&c| c == 0).next().unwrap_or_default()
}

/// The last component of `path`.
pub fn file_name(path: &str) -> String {
    std::path::Path::new(path).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Whether the regex `pattern` matches somewhere in `s`.
pub fn contains(s: &str, pattern: &str) -> bool {
    modsecurity::internal::Regex::new(pattern).is_ok_and(|re| re.is_match(s.as_bytes()))
}

pub fn json_int(v: Option<&JsonValue>) -> i64 {
    v.and_then(|v| v.as_i64()).unwrap_or(0)
}

/// `CustomDebugLog`: keeps every line in memory so tests can match it.
/// A clone is the same log: one is given to the rules.
#[derive(Default, Clone)]
pub struct CustomDebugLog {
    log: Arc<Mutex<String>>,
}

impl CustomDebugLog {
    pub fn log_messages(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// `contains(pattern)`: regex search over the whole log.
    pub fn contains(&self, pattern: &str) -> bool {
        contains(&self.log.lock().unwrap(), pattern)
    }
}

impl DebugLog for CustomDebugLog {
    fn write(&self, level: u8, id: &str, uri: &str, msg: &str) {
        let mut l = self.log.lock().unwrap();
        l.push_str(&format!("[{}] [{}] [{}] {}\n", id, uri, level, msg));
    }
}

pub fn lossy(s: &[u8]) -> String {
    String::from_utf8_lossy(s).into_owned()
}
