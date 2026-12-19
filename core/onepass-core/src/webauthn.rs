//! WebAuthn passkey cryptography: credential creation, registration and
//! assertion data for ES256 (ECDSA P-256 with SHA-256) and ES384 (ECDSA
//! P-384 with SHA-384).
//!
//! The algorithm of a stored passkey is read from its PKCS#8 key (the curve
//! OID), so no field records it and older passkeys stay ES256.
//!
//! The private key never leaves this module as anything but the PKCS#8 DER
//! stored in `PasskeyCredential`. CBOR is written by hand: the structures are
//! few and fixed.

use crate::crypto::random::{fill_random, random_array};
use crate::model::PasskeyCredential;
use crate::{Error, Result};
use aws_lc_rs::digest::{self, SHA256, digest};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::hmac::{self, HMAC_SHA256};
// aws-lc ignores this argument: its ECDSA nonce comes from its own DRBG,
// hedged with the private key and the digest (inherited from BoringSSL).
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, KeyPair,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// OnePass authenticator AAGUID, drawn once at random and fixed.
pub const AAGUID: [u8; 16] = [
    0x0e, 0x0f, 0xd0, 0x5b, 0xa7, 0xc9, 0x85, 0x8d, 0xa5, 0xba, 0x7e, 0x69, 0x5e, 0x91, 0xc3, 0x6c,
];

const MAX_RP_ID: usize = 253;
const MAX_USER_HANDLE: usize = 64;
const MAX_USER_NAME: usize = 1024;
const CREDENTIAL_ID_LEN: usize = 16;

// Authenticator data flags: UP, UV, BE, BS, AT.
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// COSE algorithm identifier of ES256.
pub const COSE_ES256: i64 = -7;
/// COSE algorithm identifier of ES384.
pub const COSE_ES384: i64 = -35;

/// Signature algorithm of a passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlgorithm {
    /// ECDSA P-256 with SHA-256 (COSE -7).
    Es256,
    /// ECDSA P-384 with SHA-384 (COSE -35).
    Es384,
}

impl PasskeyAlgorithm {
    const ALL: [PasskeyAlgorithm; 2] = [PasskeyAlgorithm::Es256, PasskeyAlgorithm::Es384];

    /// COSE algorithm identifier.
    pub fn cose(self) -> i64 {
        match self {
            PasskeyAlgorithm::Es256 => COSE_ES256,
            PasskeyAlgorithm::Es384 => COSE_ES384,
        }
    }

    /// The algorithm of a COSE identifier, when OnePass creates it.
    pub fn from_cose(alg: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.cose() == alg)
    }

    /// The algorithm for a relying party's `pubKeyCredParams`, given as COSE
    /// identifiers in its order of preference: the first one OnePass
    /// creates. An empty list is the WebAuthn default (ES256 and RS256), so
    /// ES256. `None` when the list names neither ES256 nor ES384.
    pub fn choose(requested: &[i64]) -> Option<Self> {
        if requested.is_empty() {
            return Some(PasskeyAlgorithm::Es256);
        }
        requested.iter().find_map(|&a| Self::from_cose(a))
    }

    fn signing(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            PasskeyAlgorithm::Es256 => &ECDSA_P256_SHA256_ASN1_SIGNING,
            PasskeyAlgorithm::Es384 => &ECDSA_P384_SHA384_ASN1_SIGNING,
        }
    }

    /// Field element length in bytes.
    fn field_len(self) -> usize {
        match self {
            PasskeyAlgorithm::Es256 => 32,
            PasskeyAlgorithm::Es384 => 48,
        }
    }
}

/// Result of a registration: what the system needs to complete it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// Result of an assertion (sign-in).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    /// ECDSA signature (P-256 with SHA-256, or P-384 with SHA-384), DER
    /// encoded.
    pub signature: Vec<u8>,
}

/// Create a fresh ES256 passkey for `rp_id`. The private key is PKCS#8 DER,
/// the same format the CXF import stores.
pub fn new_credential(
    rp_id: &str,
    user_name: &str,
    user_handle: &[u8],
    now: OffsetDateTime,
) -> Result<PasskeyCredential> {
    new_credential_with(PasskeyAlgorithm::Es256, rp_id, user_name, user_handle, now)
}

/// Create a fresh passkey of algorithm `alg` for `rp_id`.
pub fn new_credential_with(
    alg: PasskeyAlgorithm,
    rp_id: &str,
    user_name: &str,
    user_handle: &[u8],
    now: OffsetDateTime,
) -> Result<PasskeyCredential> {
    check_rp_id(rp_id)?;
    if user_handle.len() > MAX_USER_HANDLE {
        return Err(Error::InvalidFormat("passkey user handle"));
    }
    if user_name.len() > MAX_USER_NAME {
        return Err(Error::InvalidFormat("passkey user name"));
    }
    let pkcs8 = ec_new_pkcs8(alg)?;
    Ok(PasskeyCredential {
        rp_id: rp_id.to_owned(),
        user_name: user_name.to_owned(),
        user_handle: user_handle.to_vec(),
        credential_id: random_array::<CREDENTIAL_ID_LEN>()?.to_vec(),
        private_key: pkcs8,
        created_at: now,
    })
}

/// A new P-256 or P-384 key as PKCS#8 v1 (the stored format, as aws-lc
/// writes it), its scalar from hedged randomness (`crypto::random`). The
/// key is rebuilt from an RFC 5915 `ECPrivateKey` (aws-lc computes the
/// public point); a draw outside `[1, n-1]` (odds about 2^-32 for P-256,
/// 2^-189 for P-384) is drawn again.
fn ec_new_pkcs8(alg: PasskeyAlgorithm) -> Result<Zeroizing<Vec<u8>>> {
    // SEQUENCE { INTEGER 1, OCTET STRING (n) d, [0] OID curve }.
    let oid: &[u8] = match alg {
        // prime256v1
        PasskeyAlgorithm::Es256 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        // secp384r1
        PasskeyAlgorithm::Es384 => &[0x2b, 0x81, 0x04, 0x00, 0x22],
    };
    let n = alg.field_len();
    let body = 3 + 2 + n + 4 + oid.len();
    for _ in 0..8 {
        let mut der = Zeroizing::new(Vec::with_capacity(2 + body));
        der.extend_from_slice(&[0x30, body as u8, 0x02, 0x01, 0x01, 0x04, n as u8]);
        let at = der.len();
        der.resize(at + n, 0);
        fill_random(&mut der[at..])?;
        der.extend_from_slice(&[0xa0, (2 + oid.len()) as u8, 0x06, oid.len() as u8]);
        der.extend_from_slice(oid);
        if let Ok(pair) = EcdsaKeyPair::from_private_key_der(alg.signing(), &der) {
            let doc = pair.to_pkcs8v1().map_err(|_| Error::Crypto)?;
            return Ok(Zeroizing::new(doc.as_ref().to_vec()));
        }
    }
    Err(Error::Crypto)
}

/// COSE_Key of the credential, in canonical CBOR: for ES256 (77 bytes)
/// `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`, for ES384 (110 bytes)
/// `{1: 2, 3: -35, -1: 2, -2: x, -3: y}`.
pub fn public_key_cose(cred: &PasskeyCredential) -> Result<Vec<u8>> {
    let (alg, pair) = key_pair(cred)?;
    let point = pair.public_key().as_ref();
    let n = alg.field_len();
    if point.len() != 1 + 2 * n || point[0] != 0x04 {
        return Err(Error::InvalidFormat("passkey key"));
    }
    let mut out = match alg {
        // kty 2 (EC2), alg -7, crv 1 (P-256).
        PasskeyAlgorithm::Es256 => vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21],
        // kty 2 (EC2), alg -35, crv 2 (P-384).
        PasskeyAlgorithm::Es384 => vec![0xa5, 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21],
    };
    cbor_bytes(&mut out, &point[1..1 + n]);
    out.push(0x22);
    cbor_bytes(&mut out, &point[1 + n..]);
    Ok(out)
}

/// Signature algorithm of a stored passkey, read from its key.
pub fn algorithm(cred: &PasskeyCredential) -> Result<PasskeyAlgorithm> {
    Ok(key_pair(cred)?.0)
}

/// DER `SubjectPublicKeyInfo` of the credential's public key (what the
/// WebAuthn `getPublicKey()` of a browser returns).
pub fn public_key_spki(cred: &PasskeyCredential) -> Result<Vec<u8>> {
    let (_, pair) = key_pair(cred)?;
    let der = pair.public_key().as_der().map_err(|_| Error::Crypto)?;
    Ok(der.as_ref().to_vec())
}

/// Registration data: authenticator data with the attested credential and a
/// `none` attestation object. Claims user verification (UV): the system
/// AutoFill verified the user before asking.
pub fn registration(cred: &PasskeyCredential, client_data_hash: &[u8]) -> Result<Registration> {
    registration_with_uv(cred, client_data_hash, true)
}

/// `registration`, with the UV flag set only when `uv`: a caller that did
/// not verify the user (the browser extension bridge) passes `false`.
pub fn registration_with_uv(
    cred: &PasskeyCredential,
    client_data_hash: &[u8],
    uv: bool,
) -> Result<Registration> {
    check_hash(client_data_hash)?;
    check_rp_id(&cred.rp_id)?;
    if cred.credential_id.is_empty() || cred.credential_id.len() > u16::MAX as usize {
        return Err(Error::InvalidFormat("passkey credential id"));
    }
    let cose = public_key_cose(cred)?;
    let mut auth = auth_data_header(&cred.rp_id, flags(uv) | FLAG_AT);
    auth.extend_from_slice(&AAGUID);
    auth.extend_from_slice(&(cred.credential_id.len() as u16).to_be_bytes());
    auth.extend_from_slice(&cred.credential_id);
    auth.extend_from_slice(&cose);

    // {"fmt": "none", "attStmt": {}, "authData": h'...'} in CTAP2 canonical order.
    let mut obj = vec![0xa3];
    cbor_text(&mut obj, "fmt");
    cbor_text(&mut obj, "none");
    cbor_text(&mut obj, "attStmt");
    obj.push(0xa0);
    cbor_text(&mut obj, "authData");
    cbor_bytes(&mut obj, &auth);
    Ok(Registration {
        credential_id: cred.credential_id.clone(),
        authenticator_data: auth,
        attestation_object: obj,
    })
}

/// Assertion data: authenticator data and the signature over
/// `authenticator_data || client_data_hash`. Claims user verification
/// (UV), as `registration`.
pub fn assertion(cred: &PasskeyCredential, client_data_hash: &[u8]) -> Result<Assertion> {
    assertion_with_uv(cred, client_data_hash, true)
}

/// `assertion`, with the UV flag set only when `uv`.
pub fn assertion_with_uv(
    cred: &PasskeyCredential,
    client_data_hash: &[u8],
    uv: bool,
) -> Result<Assertion> {
    check_hash(client_data_hash)?;
    check_rp_id(&cred.rp_id)?;
    let (_, pair) = key_pair(cred)?;
    let auth = auth_data_header(&cred.rp_id, flags(uv));
    let mut msg = auth.clone();
    msg.extend_from_slice(client_data_hash);
    let sig = pair
        .sign(&SystemRandom::new(), &msg)
        .map_err(|_| Error::Crypto)?;
    Ok(Assertion {
        authenticator_data: auth,
        signature: sig.as_ref().to_vec(),
    })
}

/// HKDF info of the per-passkey PRF secret.
const PRF_INFO: &[u8] = b"onepass webauthn prf v1";
/// WebAuthn's domain separator for PRF salts (WebAuthn L3, prf extension).
const PRF_SALT_LABEL: &[u8] = b"WebAuthn PRF\0";

/// The WebAuthn PRF extension for a stored passkey: one 32-byte output for
/// the relying party's `salt`, as a CTAP2 `hmac-secret` authenticator gives:
///
/// `HMAC-SHA256(secret, SHA-256("WebAuthn PRF" || 0x00 || salt))`, with
/// `secret = HKDF-SHA256(private_key, salt "", info "onepass webauthn prf
/// v1", 32)`.
///
/// The secret is derived from the stored private key (the PKCS#8 bytes
/// as kept in `PasskeyCredential`), not drawn and stored: no new field, no
/// migration, and every device holding the passkey gives the same output.
/// The salt hashing is the WebAuthn client's step, done here because the
/// system hands the extension the relying party's salts as they are.
///
/// An empty private key is refused (`InvalidFormat`): its secret would be
/// a public constant shared by every such passkey.
pub fn prf_eval(cred: &PasskeyCredential, salt: &[u8]) -> Result<[u8; 32]> {
    if cred.private_key.is_empty() {
        return Err(Error::InvalidFormat("passkey key"));
    }
    // HKDF-SHA256 with 32 output bytes is one extract and one expand
    // block, written with HMAC so it cannot fail: an empty salt is the
    // all-zero HMAC key (RFC 5869 2.2).
    let prk = Zeroizing::new(
        hmac::sign(&hmac::Key::new(HMAC_SHA256, &[0u8; 32]), &cred.private_key)
            .as_ref()
            .to_vec(),
    );
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(HMAC_SHA256, &prk));
    ctx.update(PRF_INFO);
    ctx.update(&[1]);
    let secret = Zeroizing::new(ctx.sign().as_ref().to_vec());

    let mut hashed = digest::Context::new(&SHA256);
    hashed.update(PRF_SALT_LABEL);
    hashed.update(salt);
    let hashed = hashed.finish();

    let tag = hmac::sign(&hmac::Key::new(HMAC_SHA256, &secret), hashed.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

/// UP, BE and BS always; UV when the user was verified.
fn flags(uv: bool) -> u8 {
    let base = FLAG_UP | FLAG_BE | FLAG_BS;
    if uv { base | FLAG_UV } else { base }
}

fn check_rp_id(rp_id: &str) -> Result<()> {
    if rp_id.is_empty() || rp_id.len() > MAX_RP_ID {
        return Err(Error::InvalidFormat("passkey rp id"));
    }
    Ok(())
}

fn check_hash(hash: &[u8]) -> Result<()> {
    if hash.len() != 32 {
        return Err(Error::InvalidFormat("client data hash"));
    }
    Ok(())
}

/// True when `private_key` is a key this authenticator can sign with
/// (ES256 or ES384, PKCS#8 DER, with or without its public point): the
/// check an imported passkey must pass before it is stored.
pub fn is_usable_key(private_key: &[u8]) -> bool {
    parse_key(private_key).is_some()
}

fn parse_key(private_key: &[u8]) -> Option<(PasskeyAlgorithm, EcdsaKeyPair)> {
    PasskeyAlgorithm::ALL.into_iter().find_map(|alg| {
        EcdsaKeyPair::from_pkcs8(alg.signing(), private_key)
            .ok()
            .map(|pair| (alg, pair))
    })
}

/// A key that does not parse as PKCS#8 P-256 or P-384 (for instance a
/// passkey imported with another algorithm) is rejected.
fn key_pair(cred: &PasskeyCredential) -> Result<(PasskeyAlgorithm, EcdsaKeyPair)> {
    parse_key(&cred.private_key).ok_or(Error::InvalidFormat("passkey key"))
}

/// SHA-256(rp_id) || flags || signature counter (always 0).
fn auth_data_header(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut v = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
    v.push(flags);
    v.extend_from_slice(&[0u8; 4]);
    v
}

fn cbor_head(out: &mut Vec<u8>, major: u8, len: usize) {
    let m = major << 5;
    if len < 24 {
        out.push(m | len as u8);
    } else if len < 256 {
        out.extend_from_slice(&[m | 24, len as u8]);
    } else {
        out.push(m | 25);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use aws_lc_rs::digest::{SHA256, digest};
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use time::macros::datetime;
    use zeroize::Zeroizing;

    fn cred() -> PasskeyCredential {
        new_credential(
            "example.com",
            "alice",
            &[1, 2, 3],
            datetime!(2026-10-26 12:00 UTC),
        )
        .unwrap()
    }

    #[test]
    fn cose_key_layout() {
        let c = cred();
        let k = public_key_cose(&c).unwrap();
        assert_eq!(k.len(), 77);
        assert_eq!(
            k[..10],
            [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]
        );
        assert_eq!(k[42..45], [0x22, 0x58, 0x20]);
    }

    #[test]
    fn registration_auth_data_layout() {
        let c = cred();
        let r = registration(&c, &[7u8; 32]).unwrap();
        let a = &r.authenticator_data;
        assert_eq!(a[..32], *digest(&SHA256, b"example.com").as_ref());
        assert_eq!(a[32], 0x5D);
        assert_eq!(a[33..37], [0, 0, 0, 0]);
        assert_eq!(a[37..53], AAGUID);
        assert_eq!(a[53..55], 16u16.to_be_bytes());
        assert_eq!(a[55..71], c.credential_id[..]);
        assert_eq!(a[71..], public_key_cose(&c).unwrap()[..]);
        assert_eq!(r.credential_id, c.credential_id);
    }

    #[test]
    fn attestation_object_is_canonical_none() {
        let c = cred();
        let r = registration(&c, &[7u8; 32]).unwrap();
        let mut want = vec![0xa3, 0x63];
        want.extend_from_slice(b"fmt");
        want.extend_from_slice(&[0x64]);
        want.extend_from_slice(b"none");
        want.extend_from_slice(&[0x67]);
        want.extend_from_slice(b"attStmt");
        want.extend_from_slice(&[0xa0, 0x68]);
        want.extend_from_slice(b"authData");
        assert_eq!(r.authenticator_data.len(), 148);
        want.extend_from_slice(&[0x58, 148]);
        want.extend_from_slice(&r.authenticator_data);
        assert_eq!(r.attestation_object, want);
    }

    #[test]
    fn cbor_byte_string_headers() {
        let mut v = Vec::new();
        cbor_bytes(&mut v, &[0u8; 23]);
        assert_eq!(v[..1], [0x57]);
        let mut v = Vec::new();
        cbor_bytes(&mut v, &[0u8; 300]);
        assert_eq!(v[..3], [0x59, 0x01, 0x2c]);
    }

    #[test]
    fn assertion_verifies() {
        let c = cred();
        let cdh = [9u8; 32];
        let a = assertion(&c, &cdh).unwrap();
        assert_eq!(a.authenticator_data.len(), 37);
        assert_eq!(a.authenticator_data[32], 0x1D);
        assert_eq!(a.authenticator_data[33..], [0, 0, 0, 0]);
        let cose = public_key_cose(&c).unwrap();
        let mut point = vec![0x04];
        point.extend_from_slice(&cose[10..42]);
        point.extend_from_slice(&cose[45..77]);
        let mut msg = a.authenticator_data.clone();
        msg.extend_from_slice(&cdh);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(&msg, &a.signature)
            .unwrap();
    }

    #[test]
    fn without_uv_flags_user_present_only() {
        let c = cred();
        let a = assertion_with_uv(&c, &[9u8; 32], false).unwrap();
        assert_eq!(a.authenticator_data[32], 0x19);
        let r = registration_with_uv(&c, &[7u8; 32], false).unwrap();
        assert_eq!(r.authenticator_data[32], 0x59);
        // The defaults keep UV for the system AutoFill.
        assert_eq!(
            assertion(&c, &[9u8; 32]).unwrap().authenticator_data[32],
            0x1D
        );
        assert_eq!(
            registration(&c, &[7u8; 32]).unwrap().authenticator_data[32],
            0x5D
        );
    }

    #[test]
    fn two_credentials_differ() {
        let (a, b) = (cred(), cred());
        assert_eq!(a.credential_id.len(), 16);
        assert_ne!(a.credential_id, b.credential_id);
        assert_ne!(*a.private_key, *b.private_key);
    }

    fn cred384() -> PasskeyCredential {
        new_credential_with(
            PasskeyAlgorithm::Es384,
            "example.com",
            "alice",
            &[1, 2, 3],
            datetime!(2026-10-26 12:00 UTC),
        )
        .unwrap()
    }

    #[test]
    fn es384_cose_key_layout() {
        let c = cred384();
        assert_eq!(algorithm(&c).unwrap(), PasskeyAlgorithm::Es384);
        assert_eq!(algorithm(&cred()).unwrap(), PasskeyAlgorithm::Es256);
        let k = public_key_cose(&c).unwrap();
        assert_eq!(k.len(), 110);
        // {1: 2, 3: -35, -1: 2, -2: bstr(48) ...
        assert_eq!(
            k[..11],
            [
                0xa5, 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21, 0x58, 0x30
            ]
        );
        // ... -3: bstr(48)}
        assert_eq!(k[59..62], [0x22, 0x58, 0x30]);
        let spki = public_key_spki(&c).unwrap();
        assert_eq!(
            &spki[spki.len() - 96..],
            &k[11..59]
                .iter()
                .chain(&k[62..])
                .copied()
                .collect::<Vec<u8>>()[..]
        );
    }

    #[test]
    fn es384_assertion_verifies() {
        use aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1;
        let c = cred384();
        let hash = [9u8; 32];
        let reg = registration(&c, &hash).unwrap();
        // The attested COSE key ends the authenticator data.
        let cose = public_key_cose(&c).unwrap();
        assert!(reg.authenticator_data.ends_with(&cose));
        let a = assertion(&c, &hash).unwrap();
        let mut msg = a.authenticator_data.clone();
        msg.extend_from_slice(&hash);
        let point: Vec<u8> = [&[0x04][..], &cose[11..59], &cose[62..]].concat();
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &point)
            .verify(&msg, &a.signature)
            .unwrap();
        assert!(is_usable_key(&c.private_key));
        // Not a P-256 signature.
        assert!(
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
                .verify(&msg, &a.signature)
                .is_err()
        );
    }

    #[test]
    fn algorithm_follows_the_relying_party_order() {
        use PasskeyAlgorithm::*;
        assert_eq!(PasskeyAlgorithm::choose(&[]), Some(Es256));
        assert_eq!(PasskeyAlgorithm::choose(&[-7]), Some(Es256));
        assert_eq!(PasskeyAlgorithm::choose(&[-35]), Some(Es384));
        assert_eq!(PasskeyAlgorithm::choose(&[-35, -7]), Some(Es384));
        assert_eq!(PasskeyAlgorithm::choose(&[-7, -35]), Some(Es256));
        // EdDSA and RS256 first: skipped, the first supported one wins.
        assert_eq!(PasskeyAlgorithm::choose(&[-8, -257, -35, -7]), Some(Es384));
        assert_eq!(PasskeyAlgorithm::choose(&[-8, -257]), None);
        // ML-DSA (-48, -49, -50) is not offered yet.
        assert_eq!(PasskeyAlgorithm::choose(&[-49, -50]), None);
    }

    #[test]
    fn rejects_bad_inputs() {
        let now = datetime!(2026-10-26 12:00 UTC);
        let bad = |r: crate::Result<PasskeyCredential>| {
            assert!(matches!(r, Err(Error::InvalidFormat(_))))
        };
        bad(new_credential("", "a", &[], now));
        bad(new_credential(&"a".repeat(254), "a", &[], now));
        assert!(new_credential(&"a".repeat(253), "a", &[], now).is_ok());
        bad(new_credential("x.com", "a", &[0; 65], now));
        bad(new_credential("x.com", &"a".repeat(1025), &[], now));
        let c = cred();
        assert!(matches!(
            registration(&c, &[0; 31]),
            Err(Error::InvalidFormat(_))
        ));
        assert!(matches!(
            assertion(&c, &[0; 31]),
            Err(Error::InvalidFormat(_))
        ));
    }

    #[test]
    fn rejects_foreign_key() {
        let mut c = cred();
        c.private_key = Zeroizing::new(vec![5u8; 32]);
        assert_eq!(
            assertion(&c, &[0; 32]).unwrap_err(),
            Error::InvalidFormat("passkey key")
        );
        assert_eq!(
            public_key_cose(&c).unwrap_err(),
            Error::InvalidFormat("passkey key")
        );
    }

    /// Expected value computed independently (python3 -I, hashlib + hmac,
    /// HKDF-SHA256 extract and expand written inline): private key bytes
    /// 0x00..=0x42, salt "onepass prf test salt".
    #[test]
    fn prf_matches_webauthn_mapping() {
        let mut c = cred();
        c.private_key = Zeroizing::new((0u8..67).collect());
        let out = prf_eval(&c, b"onepass prf test salt").unwrap();
        let want = "eff7d1b2fd457a350ea75d71abb086fdb55bb746bc042eb93f49848e8da249c3";
        let got: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn prf_is_per_credential() {
        let (a, b) = (cred(), cred());
        let salt = [3u8; 32];
        assert_ne!(prf_eval(&a, &salt).unwrap(), prf_eval(&b, &salt).unwrap());
        // And per salt.
        assert_ne!(
            prf_eval(&a, &salt).unwrap(),
            prf_eval(&a, &[4u8; 32]).unwrap()
        );
    }

    #[test]
    fn prf_stable_across_copies() {
        let a = cred();
        let b = a.clone();
        let salt = b"same salt on every device";
        assert_eq!(prf_eval(&a, salt).unwrap(), prf_eval(&b, salt).unwrap());
        assert_eq!(prf_eval(&a, salt).unwrap(), prf_eval(&a, salt).unwrap());
    }

    #[test]
    fn prf_refuses_empty_private_key() {
        let mut c = cred();
        c.private_key = Zeroizing::new(Vec::new());
        assert_eq!(
            prf_eval(&c, b"any salt").unwrap_err(),
            Error::InvalidFormat("passkey key")
        );
    }
}
