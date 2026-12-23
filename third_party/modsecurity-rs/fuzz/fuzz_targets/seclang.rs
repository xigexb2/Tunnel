//! Arbitrary bytes as a SecLang configuration: `modsecurity_fuzz::seclang`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::seclang::run(data));
