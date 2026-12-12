#![no_main]

//! A broker pack as a hostile download serves it: whatever the bytes, `parse` must not panic.

use libfuzzer_sys::fuzz_target;
use onepass_core::privacy::brokers::parse;

fuzz_target!(|data: &[u8]| {
    let _ = parse(data);
});
