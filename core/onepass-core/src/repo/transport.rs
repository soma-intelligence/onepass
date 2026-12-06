//! The device-local transport history (Watchtower check 18), sealed for
//! the app to keep in a file. Sealed under a key derived from the
//! account's KEM secret and bound to the account id, so the list of the
//! user's sites never sits in the clear on disk and another account's
//! file does not open. Never synced, never sent anywhere. Plain text is a
//! version byte then JSON (the observations use internally tagged enums).

use crate::crypto::aead::{Aad, BlobKind, open, seal};
use crate::crypto::key::{SymmetricKey, hkdf32};
use crate::id::Id;
use crate::repo::Repository;
use crate::store::RecordStore;
use crate::watchtower::TransportHistory;
use crate::{Error, Result};

const KEY_SALT: &[u8] = b"onepass/transport-history/v1";
const SEAL_INFO: &[u8] = b"seal";
const AAD_SCHEMA: u16 = 1;
const VERSION: u8 = 1;
/// Fixed blob id: one history per account and device.
const BLOB_ID: Id = Id(*b"transport-hist01");

fn aad() -> Aad {
    Aad {
        blob_id: BLOB_ID,
        vault_id: None,
        schema: AAD_SCHEMA,
    }
}

pub(crate) fn history_key(ikm: &[u8], account_id: Id) -> Result<SymmetricKey> {
    hkdf32(KEY_SALT, ikm, &[&account_id.0])?.derive(SEAL_INFO)
}

pub(crate) fn seal_history(key: &SymmetricKey, h: &TransportHistory) -> Result<Vec<u8>> {
    let mut plain = vec![VERSION];
    plain.extend(serde_json::to_vec(h).map_err(|_| Error::InvalidFormat("transport history"))?);
    seal(key, BlobKind::TransportHistory, &aad(), &plain)
}

/// The history in `blob`; empty for any blob that does not open or parse
/// (another account, a rotated keyset, a corrupt file): the next record
/// rewrites it.
pub(crate) fn open_history(key: &SymmetricKey, blob: &[u8]) -> TransportHistory {
    let Ok(plain) = open(key, BlobKind::TransportHistory, &aad(), blob) else {
        return TransportHistory::default();
    };
    match plain.split_first() {
        Some((&VERSION, body)) => serde_json::from_slice(body).unwrap_or_default(),
        _ => TransportHistory::default(),
    }
}

impl<S: RecordStore> Repository<S> {
    fn transport_history_key(&self) -> Result<SymmetricKey> {
        let ikm = self.account.keyset().kem.to_bytes();
        history_key(&ikm, self.account_id())
    }

    /// `h` sealed for this account.
    pub fn seal_transport_history(&self, h: &TransportHistory) -> Result<Vec<u8>> {
        seal_history(&self.transport_history_key()?, h)
    }

    /// The history in `blob`, empty when it does not open for this account.
    pub fn open_transport_history(&self, blob: &[u8]) -> TransportHistory {
        match self.transport_history_key() {
            Ok(key) => open_history(&key, blob),
            Err(_) => TransportHistory::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watchtower::transport::observe::{Kex, Observation};

    fn sample() -> TransportHistory {
        let mut h = TransportHistory::default();
        h.record(Observation {
            host: "github.com".into(),
            port: 443,
            observed_at: 1_764_892_800,
            tls_version: Some("1.3".into()),
            kex: Kex::Classic {
                group: "x25519".into(),
            },
            cert_key: None,
            hsts: None,
        });
        h
    }

    #[test]
    fn unreadable_history_is_empty() {
        let a = history_key(&[7u8; 64], Id([1; 16])).unwrap();
        let b = history_key(&[7u8; 64], Id([2; 16])).unwrap();
        let blob = seal_history(&a, &sample()).unwrap();
        assert_eq!(open_history(&a, &blob), sample());
        assert_eq!(open_history(&b, &blob), TransportHistory::default());
        assert_eq!(open_history(&a, b"garbage"), TransportHistory::default());
        let mut flipped = blob.clone();
        if let Some(last) = flipped.last_mut() {
            *last ^= 1;
        }
        assert_eq!(open_history(&a, &flipped), TransportHistory::default());
        // The sealed bytes do not show the host.
        assert!(!blob.windows(10).any(|w| w == b"github.com"));
    }
}
