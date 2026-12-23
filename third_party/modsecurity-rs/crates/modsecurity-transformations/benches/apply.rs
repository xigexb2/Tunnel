//! Each transformation on values of 6 and 15 bytes (short values, as most
//! of those rules look at are) and of 4 KB.
//!
//! The value is rewritten in one buffer that is kept from one call to the
//! next, as the engine does. The values have something for every decoder
//! to decode (a value that a transformation would give back unchanged is
//! not given to it by the engine: `Transformation::leaves_unchanged`).
//!
//! `cargo bench -p modsecurity-transformations --bench apply [-- <filter>]`

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use modsecurity_transformations::{Buffers, Context, Transformation, UnicodeMap};

/// Text with what the transformations look for: escapes, entities,
/// comments, white space, path segments, UTF-8, upper case, `0x`.
const PIECES: &[u8] = b"Ab%20c&amp;d\\x41/*x*/ e\t\xc3\xa9../F0x41+%u0041\0 'g';--h";

fn value(len: usize) -> Vec<u8> {
    PIECES.iter().copied().cycle().take(len).collect()
}

fn bench(c: &mut Criterion) {
    let map = UnicodeMap::default();
    let context = Context { unicode_map: Some(&map) };
    let sizes = [6, 15, 4096];
    let inputs: Vec<Vec<u8>> = sizes.iter().map(|&len| value(len)).collect();
    for &t in Transformation::ALL {
        let mut group = c.benchmark_group(t.name());
        for input in &inputs {
            group.throughput(Throughput::Bytes(input.len() as u64));
            let mut buffer = Vec::new();
            let mut buffers = Buffers::default();
            group.bench_with_input(BenchmarkId::from_parameter(input.len()), input, |b, input| {
                b.iter(|| {
                    buffer.clear();
                    buffer.extend_from_slice(black_box(input));
                    t.apply(&mut buffer, &mut buffers, &context);
                    black_box(buffer.len())
                })
            });
        }
        group.finish();
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(std::time::Duration::from_millis(300)).measurement_time(std::time::Duration::from_secs(1));
    targets = bench
}
criterion_main!(benches);
