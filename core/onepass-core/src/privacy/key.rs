//! The privacy key of an account: an Ed25519 key every device of the account derives the same
//! way, that signs the calls to the privacy service (the mailbox request signature, spec 4.7 of
//! the mailbox) and the mandate of the managed service. Its public key is the only name the
//! service knows the account by. Also the sealing of the managed-service profile to the
//! service's hybrid ML-KEM-1024 + X25519 key.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_1024};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use onepass_mailbox_proto::{
    SignatureParams, content_digest, credential_id, signature_base, signature_header,
    signature_input_header,
};
use zeroize::Zeroizing;

use crate::{Error, Id, Result};

const KEY_SALT: &[u8] = b"onepass.privacy.key.v1";
/// Salt of the HKDF of a sealed profile.
pub const SEAL_SALT: &[u8] = b"onepass.privacy.seal.v2";
/// First byte of a sealed profile. Version 1 (X25519 alone) is gone: a profile recorded in
/// transit would have opened to whoever breaks X25519 later.
pub const SEAL_VERSION: u8 = 2;
/// The header the service reads the public key from.
pub const KEY_HEADER: &str = "privacy-key";
/// Largest plaintext sealed for the service.
pub const MAX_SEAL_PLAINTEXT: usize = 64 * 1024;

/// The headers of one signed call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
    /// Base64url (no padding) of the 32-byte public key, for `Privacy-Key`.
    pub privacy_key: String,
}

/// The account's privacy key.
pub struct PrivacyKey {
    pair: Ed25519KeyPair,
}

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let prk = Salt::new(HKDF_SHA256, salt).extract(ikm);
    prk.expand(info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| Error::Crypto)
}

impl PrivacyKey {
    /// HKDF-SHA256 of the account's secret key material (`ikm`), salted with the privacy label
    /// and bound to the account id, as the Ed25519 seed.
    pub fn derive(ikm: &[u8], account_id: Id) -> Result<PrivacyKey> {
        let mut seed = Zeroizing::new([0u8; 32]);
        hkdf(KEY_SALT, ikm, &[&account_id.0], seed.as_mut())?;
        Self::from_seed(&seed)
    }

    /// The key of a 32-byte seed (tests and vectors).
    pub fn from_seed(seed: &[u8; 32]) -> Result<PrivacyKey> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| Error::Crypto)?;
        Ok(PrivacyKey { pair })
    }

    pub fn public_key(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.pair.public_key().as_ref());
        out
    }

    /// The fingerprint the service files the account under (the mailbox credential id).
    pub fn key_id(&self) -> [u8; 16] {
        credential_id(&self.public_key())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(self.pair.sign(msg).as_ref());
        out
    }

    /// The headers of a call `method target` with `body`, dated `created` (Unix seconds), with
    /// a fresh 16-byte `nonce`. `target` is the path (and query) relative to the service base.
    pub fn sign_request(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
        created: i64,
        nonce: [u8; 16],
    ) -> Result<SignedHeaders> {
        let digest = content_digest(body);
        let params = SignatureParams {
            created,
            nonce,
            keyid: self.key_id(),
        };
        let base = signature_base(method, target, &digest, &params)
            .map_err(|_| Error::InvalidFormat("privacy request target"))?;
        let sig = self.sign(&base);
        Ok(SignedHeaders {
            content_digest: digest,
            signature_input: signature_input_header(&params),
            signature: signature_header(&sig),
            privacy_key: BASE64URL_NOPAD.encode(&self.public_key()),
        })
    }
}

fn sha_hex(b: &[u8]) -> String {
    HEXLOWER.encode(digest(&SHA256, b).as_ref())
}

/// The exact bytes a mandate signature covers (spec 7.1): the label, then the SHA-256 of the
/// text shown, the start and end dates, the SHA-256 of the sealed profile and the SHA-256 of the
/// broker ids joined by newlines, one per line.
pub fn mandate_message(
    text: &str,
    starts: &str,
    ends: &str,
    sealed_profile: &[u8],
    broker_ids: &[String],
) -> Vec<u8> {
    format!(
        "cleon-privacy-mandate-v1\n{}\n{starts}\n{ends}\n{}\n{}",
        sha_hex(text.as_bytes()),
        sha_hex(sealed_profile),
        sha_hex(broker_ids.join("\n").as_bytes()),
    )
    .into_bytes()
}

fn seal_key(ikm: &[u8], ct: &[u8], eph: &[u8], recipient_x25519: &[u8]) -> Result<LessSafeKey> {
    let mut k = Zeroizing::new([0u8; 32]);
    hkdf(SEAL_SALT, ikm, &[ct, eph, recipient_x25519], k.as_mut())?;
    let unbound = UnboundKey::new(&AES_256_GCM, k.as_ref()).map_err(|_| Error::Crypto)?;
    Ok(LessSafeKey::new(unbound))
}

fn agree(private: &PrivateKey, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    agreement::agree(
        private,
        UnparsedPublicKey::new(&X25519, peer),
        Error::Crypto,
        |s| Ok(Zeroizing::new(s.to_vec())),
    )
}

/// Length of the service's seal key: `ml-kem-1024 encapsulation key (1568) || x25519 (32)`.
pub const SEAL_PUBLIC_LEN: usize = MLKEM_EK_LEN + 32;
const MLKEM_EK_LEN: usize = 1568;
const MLKEM_CT_LEN: usize = 1568;
/// `version (1) || ml-kem ciphertext (1568) || ephemeral x25519 (32)`.
const SEAL_HEADER_LEN: usize = 1 + MLKEM_CT_LEN + 32;

/// Seals `plaintext` to the service's hybrid key (`SEAL_PUBLIC_LEN` bytes: ML-KEM-1024
/// encapsulation key then X25519 public key), so that a profile recorded today stays closed
/// unless both ML-KEM-1024 and X25519 fall. Blob: version byte (2), ML-KEM ciphertext (1568),
/// ephemeral X25519 public key (32), nonce (12), AES-256-GCM ciphertext and tag. The key is
/// HKDF-SHA256 with salt `SEAL_SALT`, input `ss_mlkem || ss_x25519`, info `ct_mlkem ||
/// eph_x25519 || recipient_x25519`; the additional data is the header (version, ciphertext,
/// ephemeral key).
pub fn seal_to(recipient: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_SEAL_PLAINTEXT {
        return Err(Error::InvalidFormat("sealed profile too large"));
    }
    if recipient.len() != SEAL_PUBLIC_LEN {
        return Err(Error::InvalidFormat("seal key length"));
    }
    let (ek, recipient_x) = recipient.split_at(MLKEM_EK_LEN);
    let ek =
        EncapsulationKey::new(&ML_KEM_1024, ek).map_err(|_| Error::InvalidFormat("seal key"))?;
    let (ct, ss_mlkem) = ek.encapsulate().map_err(|_| Error::Crypto)?;
    let eph = PrivateKey::from_private_key(&X25519, &*crate::crypto::kem::x25519_generate()?)
        .map_err(|_| Error::Crypto)?;
    let eph_pub = eph.compute_public_key().map_err(|_| Error::Crypto)?;
    let eph_pub = eph_pub.as_ref().to_vec();
    let ss_x = agree(&eph, recipient_x)?;
    let mut ikm = Zeroizing::new(ss_mlkem.as_ref().to_vec());
    ikm.extend_from_slice(&ss_x);
    let key = seal_key(&ikm, ct.as_ref(), &eph_pub, recipient_x)?;
    let nonce = crate::crypto::random_array::<NONCE_LEN>()?;
    let mut aad = Vec::with_capacity(SEAL_HEADER_LEN);
    aad.push(SEAL_VERSION);
    aad.extend_from_slice(ct.as_ref());
    aad.extend_from_slice(&eph_pub);
    let mut body = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(&aad),
        &mut body,
    )
    .map_err(|_| Error::Crypto)?;
    let mut out = aad;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a `seal_to` blob with the service's secret (the service side; here for tests and the
/// shared vector): `ml-kem-1024 decapsulation key (3168) || x25519 private key (32)`, the
/// layout of `HybridKemSecret::to_bytes`.
pub fn open_sealed(secret: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || Error::InvalidFormat("sealed profile");
    if blob.len() < SEAL_HEADER_LEN + NONCE_LEN + 16 || blob[0] != SEAL_VERSION {
        return Err(bad());
    }
    let secret = crate::crypto::HybridKemSecret::from_bytes(secret)?;
    let raw = secret.to_bytes();
    let (dk, x) = raw.split_at(raw.len() - 32);
    let recipient_x = secret.public()?.x25519;
    let ct = &blob[1..1 + MLKEM_CT_LEN];
    let eph = &blob[1 + MLKEM_CT_LEN..SEAL_HEADER_LEN];
    let ss_mlkem = crate::crypto::kem::mlkem_decapsulate(dk, ct)?;
    let key = PrivateKey::from_private_key(&X25519, x).map_err(|_| Error::Crypto)?;
    let ss_x = agree(&key, eph)?;
    let mut ikm = Zeroizing::new(ss_mlkem.to_vec());
    ikm.extend_from_slice(&ss_x);
    let k = seal_key(&ikm, ct, eph, &recipient_x)?;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&blob[SEAL_HEADER_LEN..SEAL_HEADER_LEN + NONCE_LEN]);
    let mut body = Zeroizing::new(blob[SEAL_HEADER_LEN + NONCE_LEN..].to_vec());
    let n = k
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&blob[..SEAL_HEADER_LEN]),
            body.as_mut(),
        )
        .map_err(|_| bad())?
        .len();
    body.truncate(n);
    Ok(body)
}
