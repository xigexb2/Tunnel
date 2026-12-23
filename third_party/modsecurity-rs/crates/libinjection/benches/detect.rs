//! What a call of the detectors costs, on values shaped like the ones a
//! web application firewall gives them, and their throughput on the
//! corpora.
//!
//! Most values of a request are short and harmless (a number, a name, a
//! session id), so the sets below are mostly that: `elem/s` is calls per
//! second, and the time of one call is the time of the set divided by its
//! size (`plain` has 12 values, ...). The corpora measure the other end:
//! attacks, and long benign texts.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use libinjection::testdata::samples;
use libinjection::{detect_sqli, detect_xss};

/// Values of ASCII letters and digits only.
const PLAIN: &[&str] = &[
    "42",
    "0",
    "en",
    "true",
    "desc",
    "1699999999",
    "admin",
    "9f86d081884c7d659a2feaa0c55ad015",
    "ZXhhbXBsZQ",
    "page2",
    "v1",
    "Checkout",
];

/// Short values with punctuation: what forms, query strings and cookies
/// carry.
const SHORT: &[&str] = &[
    "john.smith@example.com",
    "2026-12-15",
    "14:30:00",
    "+1 (555) 010-9999",
    "New York, NY",
    "O'Brien",
    "price_asc",
    "/products/shoes/running",
    "en-US",
    "Hello, how are you today?",
    "100%",
    "a=1",
    "width=device-width",
    "3.14159",
    "user_name-01",
    "C:\\Users\\me\\file.txt",
];

/// Header values.
const HEADERS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "en-US,en;q=0.9,de;q=0.8",
    "gzip, deflate, br, zstd",
    "https://www.example.com/search?q=running+shoes&page=2&sort=price_asc",
    "sid=9f86d081884c7d659a2feaa0c55ad015; theme=dark; _ga=GA1.2.1234567890.1699999999",
    "application/x-www-form-urlencoded; charset=UTF-8",
    "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "max-age=0",
];

/// About 2 kB of prose.
fn prose() -> String {
    "The quick brown fox jumps over the lazy dog, and then it rests for a while under the old oak tree. \
     It's a fine day; nobody minds - not even the dog. "
        .repeat(14)
}

/// About 4 kB of JSON.
fn json() -> String {
    let items: Vec<String> = (0..40)
        .map(|n| {
            format!(
                "{{\"id\": {n}, \"name\": \"item {n}\", \"price\": {n}.99, \"tags\": [\"a\", \"b\"], \"ok\": true}}"
            )
        })
        .collect();
    format!("{{\"items\": [{}], \"total\": 40}}", items.join(", "))
}

type Detect = fn(&[u8]) -> bool;

fn bench(c: &mut Criterion) {
    let owned = |values: &[&str]| values.iter().map(|v| v.as_bytes().to_vec()).collect::<Vec<_>>();
    let traffic: [(&str, Vec<Vec<u8>>); 5] = [
        ("plain", owned(PLAIN)),
        ("short", owned(SHORT)),
        ("headers", owned(HEADERS)),
        ("prose 2 kB", vec![prose().into_bytes()]),
        ("json 4 kB", vec![json().into_bytes()]),
    ];
    let detectors: [(&str, Detect); 2] = [("xss", |i| detect_xss(i).is_some()), ("sqli", |i| detect_sqli(i).is_some())];
    for (name, detect) in detectors {
        let mut group = c.benchmark_group(format!("detect_{name}"));
        for (set, inputs) in &traffic {
            assert_eq!(inputs.iter().filter(|i| detect(i)).count(), 0, "{name}: a value of `{set}` is detected");
            group.throughput(Throughput::Elements(inputs.len() as u64));
            group.bench_with_input(BenchmarkId::new("traffic", set), inputs, |b, inputs| {
                b.iter(|| inputs.iter().filter(|i| detect(black_box(i))).count())
            });
        }
        for kind in ["positive", "negative"] {
            let inputs: Vec<Vec<u8>> = samples(&format!("{name}/{kind}")).into_iter().map(|s| s.input).collect();
            let bytes: usize = inputs.iter().map(Vec::len).sum();
            group.throughput(Throughput::Bytes(bytes as u64));
            group.bench_with_input(BenchmarkId::new("corpus", kind), &inputs, |b, inputs| {
                b.iter(|| inputs.iter().filter(|i| detect(black_box(i))).count())
            });
        }
        group.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
