//! Arbitrary bytes as a configuration written in JSON:
//! `modsecurity_fuzz::json_config`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::json_config::run(data));
