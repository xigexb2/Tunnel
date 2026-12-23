//! Values through every transformation: `modsecurity_fuzz::transformations`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| modsecurity_fuzz::transformations::run(data));
