#![no_main]

//! The first flight of a hostile server to the Watchtower transport probe:
//! records, alerts and a ServerHello split anywhere. Never panics, and the
//! verdict mapping accepts whatever the parser returns.

use libfuzzer_sys::fuzz_target;
use onepass_core::watchtower::transport::observe::kex_of;
use onepass_core::watchtower::transport::parse_server_hello;

fuzz_target!(|data: &[u8]| {
    let _ = kex_of(&parse_server_hello(data));
});
