//! Values through the two detectors of libinjection: `modsecurity_fuzz::libinjection`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::libinjection::run(data));
