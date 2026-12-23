//! The request body processors through the engine: a transaction that is
//! given a body and runs its request body phase, with no rule to look at
//! the result. What is measured is the parsing and what it leaves in the
//! variables (and on disk, for uploads).
//!
//! `cargo bench -p modsecurity --bench request_body [-- <filter>]`; with
//! `-- --test` every case runs once, which `strace -c -e trace=write`
//! can count the writes of.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use modsecurity::{ModSecurity, RulesBuilder, Transaction};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const BOUNDARY: &str = "----bench7MA4YWxkTrZu0gW";

/// A multipart body: `fields` small form fields, then the `files`.
fn multipart(fields: usize, files: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for n in 0..fields {
        body.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"field{n}\"\r\n\r\nvalue {n}\r\n")
                .as_bytes(),
        );
    }
    for (n, content) in files.iter().enumerate() {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file{n}\"; filename=\"upload{n}.bin\"\r\n\
                 Content-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// `len` bytes of text in lines of 40 bytes (a CSV file).
fn text(len: usize) -> Vec<u8> {
    b"2026-12-15,alice@example.com,1234,ok,9.5\n".iter().copied().cycle().take(len).collect()
}

/// `len` random bytes (an image): a line feed every 256 bytes or so.
fn binary(len: usize) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(1);
    (0..len).map(|_| rng.random()).collect()
}

/// An array of `n` JSON objects.
fn json(n: usize) -> Vec<u8> {
    let items: Vec<String> = (0..n)
        .map(|i| format!(r#"{{"id":{i},"name":"user {i}","tags":["a","b"],"address":{{"city":"x","zip":"{i:05}"}}}}"#))
        .collect();
    format!("[{}]", items.join(",")).into_bytes()
}

/// A document of `n` XML elements with children.
fn xml(n: usize) -> Vec<u8> {
    let items: String =
        (0..n).map(|i| format!("<user id=\"{i}\"><name>user {i}</name><city>x</city></user>")).collect();
    format!("<?xml version=\"1.0\"?><users>{items}</users>").into_bytes()
}

struct Case {
    name: &'static str,
    /// Directives besides `SecRequestBodyAccess On`.
    config: &'static str,
    content_type: String,
    body: Vec<u8>,
}

fn cases() -> Vec<Case> {
    const MB: usize = 1 << 20;
    let form = format!("multipart/form-data; boundary={BOUNDARY}");
    let upload = |name, config, content: Vec<u8>| Case {
        name,
        config,
        content_type: form.clone(),
        body: multipart(2, &[&content]),
    };
    vec![
        upload("multipart/text 1 MB, counted", "", text(MB)),
        upload("multipart/text 1 MB, saved", "SecTmpSaveUploadedFiles On", text(MB)),
        upload("multipart/text 10 MB, saved", "SecTmpSaveUploadedFiles On", text(10 * MB)),
        upload("multipart/binary 10 MB, counted", "", binary(10 * MB)),
        upload("multipart/binary 10 MB, saved", "SecTmpSaveUploadedFiles On", binary(10 * MB)),
        Case { name: "multipart/10,000 fields", config: "", content_type: form.clone(), body: multipart(10_000, &[]) },
        Case { name: "json/10,000 objects", config: "", content_type: "application/json".into(), body: json(10_000) },
        Case { name: "xml/10,000 elements", config: "", content_type: "text/xml".into(), body: xml(10_000) },
        Case {
            name: "xml/10,000 elements, into ARGS",
            config: "SecParseXmlIntoArgs On",
            content_type: "text/xml".into(),
            body: xml(10_000),
        },
    ]
}

fn bench(c: &mut Criterion) {
    let uploads = std::env::temp_dir().join(format!("modsecurity-bench-{}", std::process::id()));
    std::fs::create_dir_all(&uploads).expect("the upload directory");
    let ms = ModSecurity::new();
    for case in cases() {
        let mut rules = RulesBuilder::new();
        let config = format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 134217728\n\
             SecRequestBodyNoFilesLimit 134217728\nSecUploadDir {}\n{}\n\
             SecRule REQUEST_HEADERS:Content-Type \"(?:application(?:/soap\\+|/)|text/)xml\" \
             \"id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
             SecRule REQUEST_HEADERS:Content-Type \"^application/json\" \
             \"id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON\"\n",
            uploads.display(),
            case.config
        );
        if let Err(error) = rules.load(&config) {
            // A build without the processor of the case (libxml2).
            eprintln!("{}: not run: {error:?}", case.name);
            continue;
        }
        let rules = rules.build();
        let (group, name) = case.name.split_once('/').expect("group/name");
        let mut group = c.benchmark_group(group);
        group.throughput(Throughput::Bytes(case.body.len() as u64));
        group.bench_function(name, |b| {
            b.iter(|| {
                let mut t = Transaction::new(&ms, &rules, None);
                t.process_connection("192.0.2.1", 40000, "192.0.2.2", 80);
                t.process_uri(b"/upload", b"POST", b"1.1");
                t.add_request_header(b"Host", b"bench.test");
                t.add_request_header(b"Content-Type", case.content_type.as_bytes());
                t.add_request_header(b"Content-Length", case.body.len().to_string().as_bytes());
                t.process_request_headers();
                t.append_request_body(black_box(&case.body));
                t.process_request_body();
                black_box(t.intervention().is_some())
            })
        });
        group.finish();
    }
    let _ = std::fs::remove_dir_all(&uploads);
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(20)
        .warm_up_time(std::time::Duration::from_millis(500))
        .measurement_time(std::time::Duration::from_secs(3));
    targets = bench
}
criterion_main!(benches);
