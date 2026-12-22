//! Tests only (fast-KDF test framework): signs pack manifests the way the CI
//! does (`onepass-core/examples/pack_sign.rs`), so the Swift tests can serve
//! fresh signed packs. Never built into a shipped framework.

use onepass_core::crypto::sign::{HybridSigningKey, sign_pack_manifest};
use onepass_core::{privacy::brokers, site_pack};

use crate::OnePassError;

fn key(signing_key: &[u8]) -> Result<HybridSigningKey, OnePassError> {
    HybridSigningKey::from_bytes(signing_key).map_err(|_| OnePassError::InvalidInput {
        what: "signing_key".to_owned(),
    })
}

/// Public key (2624 bytes) of a 64-byte test signing key.
#[uniffi::export]
pub fn test_pack_public_key(signing_key: Vec<u8>) -> Result<Vec<u8>, OnePassError> {
    Ok(key(&signing_key)?
        .verifying_key()
        .map_err(|_| OnePassError::InvalidInput {
            what: "signing_key".to_owned(),
        })?
        .to_raw())
}

/// The `.sig` file of a site pack (`broker == false`) or broker pack manifest.
#[uniffi::export]
pub fn test_sign_pack_manifest(
    signing_key: Vec<u8>,
    broker: bool,
    manifest: Vec<u8>,
) -> Result<Vec<u8>, OnePassError> {
    let domain = if broker {
        brokers::MANIFEST_DOMAIN
    } else {
        site_pack::MANIFEST_DOMAIN
    };
    Ok(sign_pack_manifest(&key(&signing_key)?, domain, &manifest)
        .map_err(|_| OnePassError::InvalidInput {
            what: "signing_key".to_owned(),
        })?
        .into_bytes())
}
