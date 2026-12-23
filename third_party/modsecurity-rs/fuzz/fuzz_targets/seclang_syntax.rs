//! Configurations through the SecLang grammar alone:
//! `modsecurity_fuzz::seclang_syntax`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::seclang_syntax::run(data));
