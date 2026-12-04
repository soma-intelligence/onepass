#![no_main]

//! The privacy request tracker as a hostile synced record carries it: `decode` must not panic, and
//! what it accepts encodes again.

use libfuzzer_sys::fuzz_target;
use onepass_core::privacy::requests::Tracker;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(tracker) = Tracker::decode(text) {
        let _ = tracker.encode();
    }
});
