//! Request bodies through the body processors: `modsecurity_fuzz::body`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::body::run(data));
