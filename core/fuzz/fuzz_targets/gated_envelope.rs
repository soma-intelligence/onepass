#![no_main]
//! Gated vault key records (OP-17) from a hostile store: the strict
//! decoder never panics, and whatever decodes encodes back to the same
//! bytes.

use libfuzzer_sys::fuzz_target;
use onepass_core::Id;
use onepass_core::hwgate::GatedEnvelope;

fuzz_target!(|data: &[u8]| {
    let Some((id, rest)) = data.split_first_chunk::<16>() else {
        return;
    };
    let id = Id(*id);
    if let Ok(env) = GatedEnvelope::decode(rest, id) {
        assert_eq!(env.encode().unwrap(), rest);
        // Opening with junk never panics either.
        let _ = env.open_with_prf(b"x", &[0; 32]);
    }
});
