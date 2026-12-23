//! What a client sends through the readers of its fingerprints:
//! `modsecurity_fuzz::fingerprint`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::fingerprint::run(data));
