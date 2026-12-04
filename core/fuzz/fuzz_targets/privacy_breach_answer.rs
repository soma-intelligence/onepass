#![no_main]

//! An answer of the privacy server's breach check as a hostile server sends it.

use libfuzzer_sys::fuzz_target;
use onepass_core::privacy::breaches::parse_answer;

fuzz_target!(|data: &[u8]| {
    let _ = parse_answer(data);
});
