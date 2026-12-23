//! The test vectors of the original ModSecurity
//! (`test/test-cases/secrules-language-tests`), for the crates that run
//! them without the engine (`modsecurity-transformations`,
//! `modsecurity-operators`). Included with `#[path]` from their tests,
//! which have `serde_json`; the engine's `unit_tests` utility runs the same
//! vectors through rules.

use std::path::{Path, PathBuf};

use serde_json::Value;

#[path = "json2bin.rs"]
mod json2bin;

/// The `test/` directory, which the vectors name their files relative to
/// (the crates that include this are in `crates/`).
pub fn test_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test")
}

/// Every vector of `secrules-language-tests/<kind>` (`operators`,
/// `transformations`), with its file name and its index in the file, in
/// the order of the file names.
pub fn read(kind: &str) -> Vec<(String, usize, Value)> {
    let dir = test_dir().join("test-cases/secrules-language-tests").join(kind);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    let mut vectors = Vec::new();
    for path in &files {
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        let Ok(Value::Array(list)) = serde_json::from_slice(&std::fs::read(path).unwrap()) else {
            panic!("{file}: not an array of test cases");
        };
        vectors.extend(list.into_iter().enumerate().map(|(i, v)| (file.clone(), i, v)));
    }
    vectors
}

/// The string `key` of a vector, up to its first NUL byte (the original
/// runner reads it as a C string); empty when there is none.
pub fn text(vector: &Value, key: &str) -> Vec<u8> {
    let value = vector.get(key).and_then(Value::as_str).unwrap_or_default().as_bytes();
    value.split(|&c| c == 0).next().unwrap_or_default().to_vec()
}

/// The bytes the string `key` stands for: [`text`] with its `\xHH` and
/// `\uHHHH` escapes replaced.
pub fn bytes(vector: &Value, key: &str) -> Vec<u8> {
    let mut s = text(vector, key);
    json2bin::json2bin(&mut s);
    s
}
