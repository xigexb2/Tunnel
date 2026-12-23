//! The syntax trees of the configurations in the repository, as snapshots
//! (`tests/snapshots/`): a change of the grammar shows here as a change of
//! the tree it gives. After a change that is meant, `INSTA_UPDATE=always
//! cargo test -p modsecurity-seclang` writes the new trees, for review.
//!
//! Every configuration is read both ways (at once, and statement by
//! statement), which must agree (`common::render`). With `CRS_DIR` set (an
//! OWASP CRS checkout), the CRS files are read both ways too, without a
//! snapshot (they depend on the CRS version).

mod common;

use std::fmt::Write;
use std::path::Path;

use common::{files, regression_configs, render, repo};

/// The trees of `paths`, each under its name.
fn trees<'a>(paths: impl IntoIterator<Item = &'a Path>) -> String {
    let mut out = String::new();
    for path in paths {
        let data = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let name = path.strip_prefix(repo()).unwrap_or(path).display();
        let _ = write!(out, "## {name}\n{}\n", render(&data));
    }
    out
}

#[test]
fn modsecurity_conf_recommended() {
    insta::assert_snapshot!(trees([repo().join("modsecurity.conf-recommended").as_path()]));
}

#[test]
fn the_rules_of_this_repository() {
    let paths = files(&repo().join("rules"), "conf");
    insta::assert_snapshot!(trees(paths.iter().map(|p| p.as_path())));
}

/// The configurations the regression and unit tests load from files, and
/// what the `SecRemoteRules` regression tests download.
#[test]
fn test_data() {
    let mut paths = files(&repo().join("test/test-cases/data"), "conf");
    paths.push(repo().join("test/modsecurity-regression-rules.txt"));
    insta::assert_snapshot!(trees(paths.iter().map(|p| p.as_path())));
}

/// The rules of every test of the regression suite.
#[test]
fn regression_suite() {
    let mut out = String::new();
    for file in files(&repo().join("test/test-cases/regression"), "json") {
        let name = file.file_name().expect("a file name").to_string_lossy().into_owned();
        for (i, config) in regression_configs(&file).iter().enumerate() {
            let _ = write!(out, "## {name}#{i}\n{}\n", render(config));
        }
    }
    insta::assert_snapshot!(out);
}

#[test]
fn crs() {
    let Some(dir) = std::env::var_os("CRS_DIR").map(std::path::PathBuf::from) else { return };
    let mut paths = files(&dir.join("rules"), "conf");
    paths.push(dir.join("crs-setup.conf.example"));
    for path in paths {
        let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let tree = render(&data);
        assert!(!tree.lines().any(|l| l.starts_with("error @")), "{}: {tree}", path.display());
    }
}
