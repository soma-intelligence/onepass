#![no_main]

//! A pack manifest signature as a hostile release serves it (`.sig` file, public key bytes):
//! `verify_pack_manifest` must never panic, and never accept a signature it did not make under a
//! fixed key.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use onepass_core::crypto::sign::{HybridSigningKey, HybridVerifyingKey, verify_pack_manifest};
use onepass_core::site_pack::MANIFEST_DOMAIN;

fn key() -> &'static HybridVerifyingKey {
    static K: OnceLock<HybridVerifyingKey> = OnceLock::new();
    K.get_or_init(|| {
        HybridSigningKey::from_bytes(&[5; 64])
            .unwrap()
            .verifying_key()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let (sig, rest) = data.split_at(data.len() / 2);
    // Under the fixed key, random bytes never verify.
    assert!(verify_pack_manifest(MANIFEST_DOMAIN, rest, sig, &key().to_raw()).is_err());
    // Any key bytes, any signature bytes: an error, never a panic.
    let _ = verify_pack_manifest(MANIFEST_DOMAIN, b"{}", sig, rest);
});
