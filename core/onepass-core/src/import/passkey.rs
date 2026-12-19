//! One rule for every importer that reads a passkey with its private key
//! (Bitwarden JSON, Credential Exchange, 1PUX, KeePass XML).
//!
//! A passkey is stored only when its private key signs the way the
//! authenticator will (`webauthn::is_usable_key`: ES256 or ES384, PKCS#8). Any other
//! key is kept, base64url, as a hidden `imported` field with the warning
//! `passkey_unsupported`: AutoFill never offers a passkey that cannot sign,
//! and nothing of the export is lost. The key bytes are never re-encoded.

use data_encoding::BASE64URL_NOPAD;
use zeroize::Zeroizing;

use crate::model::{FieldValue, PasskeyCredential};
use crate::webauthn;

use super::build::Draft;
use super::{Import, Warning};

/// Warning code of a passkey whose private key cannot sign.
pub(crate) const UNSUPPORTED: &str = "passkey_unsupported";

/// Adds `p` to the draft's `passkeys`, or keeps its key in `imported` with a
/// `passkey_unsupported` warning. True when the passkey was stored.
pub(crate) fn place(d: &mut Draft, p: PasskeyCredential, entry: u32, out: &mut Import) -> bool {
    if webauthn::is_usable_key(&p.private_key) {
        d.set_value("passkeys", FieldValue::Passkey(p));
        return true;
    }
    let encoded = Zeroizing::new(BASE64URL_NOPAD.encode(&p.private_key));
    d.extra(&format!("Passkey {}", p.rp_id), &encoded, true);
    out.warnings.push(Warning {
        entry,
        code: UNSUPPORTED,
    });
    false
}

/// The DER bytes of a PEM block (`-----BEGIN ...-----` lines dropped, base64
/// body joined). `None` when no body decodes.
pub(crate) fn pem_der(pem: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(String::with_capacity(pem.len()));
    for line in pem.lines().map(str::trim) {
        if line.starts_with("-----") {
            continue;
        }
        body.push_str(line);
    }
    let der = super::cxf::b64(&body)?;
    (!der.is_empty()).then(|| Zeroizing::new(der))
}

/// A throwaway P-256 key generated for these tests only (PKCS#8 with its
/// public key, base64url): never a real secret.
#[cfg(test)]
pub(crate) const TEST_KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpCI7ScB6Q0aGhvV2LRZyqsyjSMSulOD0bZzTPCDLoduhRANCAARRuxaauY6DfxjDPU3_MV-VnzsXtfU7zSsFmbbP6khJ4MWJXACddTC9k53AZeRS_Dwq92y4HgadJ7NKHEuf3fI1";

/// The same key without its public point (RFC 5915 `publicKey` omitted).
#[cfg(test)]
pub(crate) const TEST_KEY_NO_PUBLIC_B64: &str =
    "MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCCkIjtJwHpDRoaG9XYtFnKqzKNIxK6U4PRtnNM8IMuh2w";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ItemType;
    use time::OffsetDateTime;

    fn cred(key: Vec<u8>) -> PasskeyCredential {
        PasskeyCredential {
            rp_id: "example.com".into(),
            user_name: "alice".into(),
            user_handle: vec![1],
            credential_id: vec![2, 3],
            private_key: Zeroizing::new(key),
            created_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn b64(s: &str) -> Vec<u8> {
        super::super::cxf::b64(s).unwrap()
    }

    #[test]
    fn usable_key_becomes_a_passkey() {
        let mut out = Import::default();
        let mut d = Draft::new(ItemType::Login);
        d.set("username", "alice");
        assert!(place(&mut d, cred(b64(TEST_KEY_B64)), 0, &mut out));
        d.finish(0, &mut out);
        let item = &out.items[0].item;
        assert!(matches!(
            item.field("passkeys").map(|f| &f.value),
            Some(FieldValue::Passkey(p)) if p.private_key.as_slice() == b64(TEST_KEY_B64)
        ));
        assert!(out.warnings.is_empty());
    }

    #[test]
    fn es384_key_becomes_a_passkey() {
        // A fresh P-384 key, PKCS#8 as an exporter writes it.
        let key = crate::webauthn::new_credential_with(
            crate::webauthn::PasskeyAlgorithm::Es384,
            "example.com",
            "alice",
            &[1],
            OffsetDateTime::UNIX_EPOCH,
        )
        .unwrap()
        .private_key
        .to_vec();
        let mut out = Import::default();
        let mut d = Draft::new(ItemType::Login);
        assert!(place(&mut d, cred(key.clone()), 0, &mut out));
        d.finish(0, &mut out);
        let Some(FieldValue::Passkey(p)) = out.items[0].item.field("passkeys").map(|f| &f.value)
        else {
            panic!("passkey")
        };
        assert_eq!(p.private_key.as_slice(), key);
        assert_eq!(
            crate::webauthn::algorithm(p).unwrap(),
            crate::webauthn::PasskeyAlgorithm::Es384
        );
        assert!(out.warnings.is_empty());
    }

    #[test]
    fn key_without_public_point_is_usable_and_kept_byte_for_byte() {
        let key = b64(TEST_KEY_NO_PUBLIC_B64);
        let mut out = Import::default();
        let mut d = Draft::new(ItemType::Login);
        assert!(place(&mut d, cred(key.clone()), 0, &mut out));
        d.finish(0, &mut out);
        let Some(FieldValue::Passkey(p)) = out.items[0].item.field("passkeys").map(|f| &f.value)
        else {
            panic!("passkey")
        };
        assert_eq!(p.private_key.as_slice(), key);
    }

    #[test]
    fn unusable_key_is_kept_hidden_with_a_warning() {
        let mut out = Import::default();
        let mut d = Draft::new(ItemType::Login);
        d.set("username", "alice");
        d.set("password", "pw");
        assert!(!place(&mut d, cred(b"not a key".to_vec()), 4, &mut out));
        d.finish(4, &mut out);
        let item = &out.items[0].item;
        assert!(
            item.field("passkeys")
                .is_none_or(|f| !matches!(f.value, FieldValue::Passkey(_)))
        );
        let kept = item
            .sections
            .iter()
            .filter(|s| s.id == "imported")
            .flat_map(|s| &s.fields)
            .find(|f| f.label == "Passkey example.com")
            .expect("kept");
        assert!(
            matches!(&kept.value, FieldValue::Concealed(s) if s.as_str() == BASE64URL_NOPAD.encode(b"not a key"))
        );
        assert_eq!(
            out.warnings,
            [Warning {
                entry: 4,
                code: "passkey_unsupported"
            }]
        );
    }

    #[test]
    fn pem_body_decodes() {
        let body = TEST_KEY_B64.replace('-', "+").replace('_', "/");
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n{}\n-----END PRIVATE KEY-----\n",
            &body[..64],
            &body[64..]
        );
        assert_eq!(pem_der(&pem).unwrap().as_slice(), b64(TEST_KEY_B64));
        assert!(pem_der("-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----").is_none());
        assert!(pem_der("!!!").is_none());
    }
}
