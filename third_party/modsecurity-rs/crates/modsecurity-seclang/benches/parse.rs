//! Reading OWASP CRS with the grammar: each file at once (`statements`, the
//! usual case), and statement by statement (as after a syntax error),
//! building the whole syntax tree.
//!
//! `CRS_DIR` names a CRS checkout (`rules/*.conf` and
//! `crs-setup.conf.example` are read); without it, the configurations of
//! this repository are read instead (`modsecurity.conf-recommended` and
//! `rules/*.conf`), which is much less text.
//!
//! `CRS_DIR=... cargo bench -p modsecurity-seclang --bench parse`

use std::hint::black_box;
use std::path::{Path, PathBuf};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use modsecurity_seclang::{Source, Statements, statements, statements_one_by_one};

fn conf_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "conf"))
        .collect();
    v.sort();
    v
}

/// The configurations to read, and what they are.
fn configurations() -> (Vec<Vec<u8>>, &'static str) {
    let (paths, what) = match std::env::var_os("CRS_DIR") {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            let mut paths = conf_files(&dir.join("rules"));
            paths.push(dir.join("crs-setup.conf.example"));
            (paths, "crs")
        }
        None => {
            let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let mut paths = conf_files(&repo.join("rules"));
            paths.push(repo.join("modsecurity.conf-recommended"));
            (paths, "repository")
        }
    };
    let data = paths.iter().map(|p| std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).collect();
    (data, what)
}

fn bench(c: &mut Criterion) {
    let (configs, what) = configurations();
    let sources: Vec<Source<'_>> = configs.iter().map(|data| Source::new(data)).collect();
    let mut group = c.benchmark_group(what);
    group.throughput(Throughput::Bytes(configs.iter().map(|d| d.len() as u64).sum()));
    let read = |read: for<'s, 'a> fn(&'s Source<'a>) -> Statements<'s, 'a>| {
        let mut statements = 0;
        for source in &sources {
            for s in read(black_box(source)) {
                black_box(s.expect("the configuration parses"));
                statements += 1;
            }
        }
        statements
    };
    group.bench_function("whole_file", |b| b.iter(|| read(statements)));
    group.bench_function("statement_by_statement", |b| b.iter(|| read(statements_one_by_one)));
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
