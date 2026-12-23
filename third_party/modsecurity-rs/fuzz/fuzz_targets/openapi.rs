//! Requests against an OpenAPI document: `modsecurity_fuzz::openapi`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::openapi::run(data));
