//! What the syntax tests share: the rendering of the syntax tree
//! (`render.rs`), and the configurations they read.

#![allow(dead_code)] // Each test file uses a part.

mod render;

use std::path::{Path, PathBuf};

pub use render::*;

/// The root of the repository.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The files of `dir` with the extension `ext`, sorted.
pub fn files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .collect();
    v.sort();
    v
}

/// The configuration of each test of a regression JSON file: its rules,
/// one per line, as the regression runner loads them.
pub fn regression_configs(file: &Path) -> Vec<Vec<u8>> {
    use serde_json::Value;
    let data = std::fs::read(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let tests = match serde_json::from_slice(&data).unwrap_or_else(|e| panic!("{}: {e}", file.display())) {
        Value::Array(a) => a,
        other => vec![other],
    };
    tests
        .iter()
        .filter_map(|t| match t.get("rules") {
            Some(Value::Array(lines)) => Some(lines.iter().fold(Vec::new(), |mut rules, l| {
                rules.extend_from_slice(l.as_str().unwrap_or_default().as_bytes());
                rules.push(b'\n');
                rules
            })),
            _ => None,
        })
        .collect()
}
