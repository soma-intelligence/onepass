//! SSH keys: generation, import (OpenSSH, PEM PKCS#8 / PKCS#1 / SEC1),
//! OpenSSH export, signing and verification.
//!
//! The classical cryptography goes through aws-lc-rs; the ML-DSA half of the
//! post-quantum composites goes through [`crate::composite`]. Signature
//! blobs follow RFC 4253 6.6, RFC 5656 3.1.2, RFC 8332 3, RFC 8709 6 and
//! draft-ietf-sshm-composite-sigs 4.2.

use std::fmt;
use std::str::FromStr;

use aws_lc_rs::encoding::{AsBigEndian, AsDer};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeyPairComponents, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm, Ed25519KeyPair,
    KeyPair as _, RsaPublicKeyComponents, UnparsedPublicKey,
};
use crypto_bigint::{BoxedUint, NonZero};
use data_encoding::BASE64_NOPAD;
use onepass_core::crypto::random::fill_random;
use zeroize::{Zeroize, Zeroizing};

use crate::composite::{self, Level, MLDSA44_ED25519, MLDSA87_P384, MlDsa, SEED_LEN};
use crate::der;
use crate::openssh::{self, Container, OPENSSH_LABEL};
use crate::wire::{SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, SshReader, SshWriter};

const ED25519: &str = "ssh-ed25519";
const SSH_RSA: &str = "ssh-rsa";
const RSA_SHA2_256: &str = "rsa-sha2-256";
const RSA_SHA2_512: &str = "rsa-sha2-512";

/// Key type accepted by [`AgentKey::generate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// Ed25519 (`ssh-ed25519`).
    Ed25519,
    /// ECDSA over NIST P-256 (`ecdsa-sha2-nistp256`).
    EcdsaP256,
    /// ECDSA over NIST P-384 (`ecdsa-sha2-nistp384`).
    EcdsaP384,
    /// ECDSA over NIST P-521 (`ecdsa-sha2-nistp521`).
    EcdsaP521,
    /// RSA, 3072-bit modulus (`ssh-rsa`).
    Rsa3072,
    /// RSA, 4096-bit modulus (`ssh-rsa`).
    Rsa4096,
    /// Post-quantum composite ML-DSA-44 + Ed25519 (`ssh-mldsa44-ed25519`).
    MlDsa44Ed25519,
    /// Post-quantum composite ML-DSA-87 + ECDSA P-384 (`ssh-mldsa87-p384`).
    MlDsa87P384,
}

impl FromStr for KeyType {
    type Err = KeyError;

    fn from_str(s: &str) -> Result<Self, KeyError> {
        Ok(match s {
            "ed25519" => KeyType::Ed25519,
            "ecdsa-p256" => KeyType::EcdsaP256,
            "ecdsa-p384" => KeyType::EcdsaP384,
            "ecdsa-p521" => KeyType::EcdsaP521,
            "rsa-3072" => KeyType::Rsa3072,
            "rsa-4096" => KeyType::Rsa4096,
            "mldsa44-ed25519" => KeyType::MlDsa44Ed25519,
            "mldsa87-p384" => KeyType::MlDsa87P384,
            _ => return Err(KeyError::Unsupported("key type")),
        })
    }
}

/// Key error. `Display` never includes key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// A valid but unsupported key, format or algorithm.
    Unsupported(&'static str),
    /// Malformed or inconsistent key data.
    BadKey,
    /// Wrong passphrase for an encrypted key.
    BadPassphrase,
    /// The key is encrypted and no passphrase was given.
    NeedPassphrase,
    /// A cryptographic operation failed, or a signature did not verify.
    Crypto,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Unsupported(what) => write!(f, "unsupported: {what}"),
            KeyError::BadKey => f.write_str("malformed or inconsistent SSH key"),
            KeyError::BadPassphrase => f.write_str("wrong passphrase"),
            KeyError::NeedPassphrase => f.write_str("the key is encrypted: a passphrase is needed"),
            KeyError::Crypto => f.write_str("cryptographic operation failed"),
        }
    }
}

impl std::error::Error for KeyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    const ALL: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

    fn identifier(self) -> &'static str {
        match self {
            Curve::P256 => "nistp256",
            Curve::P384 => "nistp384",
            Curve::P521 => "nistp521",
        }
    }

    fn algorithm_name(self) -> &'static str {
        match self {
            Curve::P256 => "ecdsa-sha2-nistp256",
            Curve::P384 => "ecdsa-sha2-nistp384",
            Curve::P521 => "ecdsa-sha2-nistp521",
        }
    }

    fn from_algorithm_name(name: &str) -> Option<Self> {
        Curve::ALL.into_iter().find(|c| c.algorithm_name() == name)
    }

    /// Field element length in bytes.
    fn field_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    fn signing(self) -> &'static EcdsaSigningAlgorithm {
        match self {
            Curve::P256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            Curve::P384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            Curve::P521 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        }
    }

    fn verifying(self) -> &'static EcdsaVerificationAlgorithm {
        match self {
            Curve::P256 => &signature::ECDSA_P256_SHA256_FIXED,
            Curve::P384 => &signature::ECDSA_P384_SHA384_FIXED,
            Curve::P521 => &signature::ECDSA_P521_SHA512_FIXED,
        }
    }
}

enum Inner {
    Ed25519 {
        pair: Ed25519KeyPair,
        seed: Zeroizing<[u8; 32]>,
        public: [u8; 32],
    },
    Ecdsa {
        curve: Curve,
        pair: EcdsaKeyPair,
        /// Private scalar, big-endian, padded to the field length.
        scalar: Zeroizing<Vec<u8>>,
        /// Uncompressed SEC1 public point.
        point: Vec<u8>,
    },
    Rsa {
        pair: RsaKeyPair,
        n: Vec<u8>,
        e: Vec<u8>,
        d: Zeroizing<Vec<u8>>,
        p: Zeroizing<Vec<u8>>,
        q: Zeroizing<Vec<u8>>,
        iqmp: Zeroizing<Vec<u8>>,
    },
    /// Post-quantum composite: the ML-DSA half and the classical half (an
    /// Ed25519 key with ML-DSA-44, an ECDSA P-384 key with ML-DSA-87). Every
    /// signature carries both.
    Composite {
        mldsa: MlDsa,
        classical: Box<AgentKey>,
    },
}

/// A private SSH key. Private material lives in zeroizing buffers (and in
/// aws-lc key objects, which clear it when freed), so it is wiped on drop.
/// `Debug` shows only the algorithm and the fingerprint.
pub struct AgentKey {
    inner: Inner,
}

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentKey")
            .field("algorithm", &self.algorithm_name())
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

fn rejected<T>(_: T) -> KeyError {
    KeyError::BadKey
}

fn crypto<T>(_: T) -> KeyError {
    KeyError::Crypto
}

/// A new ECDSA key whose scalar comes from the hedged random source, read
/// back by aws-lc from an RFC 5915 `ECPrivateKey` (aws-lc computes the
/// public point). A draw outside `[1, n-1]` is drawn again.
fn hedged_ecdsa(curve: Curve) -> Result<EcdsaKeyPair, KeyError> {
    let (oid, top_mask): (&[u8], u8) = match curve {
        Curve::P256 => (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 0xff),
        Curve::P384 => (&[0x2b, 0x81, 0x04, 0x00, 0x22], 0xff),
        // 521 bits in 66 bytes: the top byte holds one bit.
        Curve::P521 => (&[0x2b, 0x81, 0x04, 0x00, 0x23], 0x01),
    };
    let n = curve.field_len();
    let body = 3 + 2 + n + 2 + 2 + oid.len();
    for _ in 0..16 {
        let mut der = Zeroizing::new(Vec::with_capacity(2 + body));
        der.extend_from_slice(&[0x30, body as u8, 0x02, 0x01, 0x01, 0x04, n as u8]);
        let at = der.len();
        der.resize(at + n, 0);
        fill_random(&mut der[at..]).map_err(crypto)?;
        der[at] &= top_mask;
        der.extend_from_slice(&[0xa0, (2 + oid.len()) as u8, 0x06, oid.len() as u8]);
        der.extend_from_slice(oid);
        if let Ok(pair) = EcdsaKeyPair::from_private_key_der(curve.signing(), &der) {
            return Ok(pair);
        }
    }
    Err(KeyError::Crypto)
}

const RSA_KEY_SIZE: KeyError = KeyError::Unsupported("RSA key size");
/// RSA moduli accepted at import (aws-lc-rs supports 2048 to 8192 bits).
const RSA_MIN_BITS: usize = 2048;
const RSA_MAX_BITS: usize = 8192;

/// Maps an aws-lc-rs RSA rejection: a modulus outside 2048..=8192 bits is
/// unsupported rather than malformed.
fn rsa_rejected(e: aws_lc_rs::error::KeyRejected) -> KeyError {
    match e.description_() {
        "TooSmall" | "TooLarge" => RSA_KEY_SIZE,
        _ => KeyError::BadKey,
    }
}

/// Bit length of a big-endian magnitude without leading zero bytes.
fn bit_len(magnitude: &[u8]) -> usize {
    match magnitude.first() {
        None => 0,
        Some(&b) => magnitude.len() * 8 - b.leading_zeros() as usize,
    }
}

impl AgentKey {
    /// Generates a new key. Ed25519, ECDSA and ML-DSA private keys come from
    /// the core's hedged random source (`onepass_core::crypto::random`); RSA
    /// primes are drawn by aws-lc itself, which takes no outside randomness.
    pub fn generate(t: KeyType) -> Result<AgentKey, KeyError> {
        match t {
            KeyType::Ed25519 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                fill_random(&mut *seed).map_err(crypto)?;
                let pair = Ed25519KeyPair::from_seed_unchecked(&*seed).map_err(crypto)?;
                Self::from_ed25519_pair(pair)
            }
            KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::EcdsaP521 => {
                let curve = match t {
                    KeyType::EcdsaP256 => Curve::P256,
                    KeyType::EcdsaP384 => Curve::P384,
                    _ => Curve::P521,
                };
                Self::from_ecdsa_pair(curve, hedged_ecdsa(curve)?)
            }
            KeyType::Rsa3072 | KeyType::Rsa4096 => {
                let size = if t == KeyType::Rsa3072 {
                    KeySize::Rsa3072
                } else {
                    KeySize::Rsa4096
                };
                let pair = RsaKeyPair::generate(size).map_err(crypto)?;
                Self::from_rsa_pair(pair)
            }
            KeyType::MlDsa44Ed25519 => Self::composite(
                MlDsa::generate(Level::MlDsa44)?,
                Self::generate(KeyType::Ed25519)?,
            ),
            KeyType::MlDsa87P384 => Self::composite(
                MlDsa::generate(Level::MlDsa87)?,
                Self::generate(KeyType::EcdsaP384)?,
            ),
        }
    }

    /// Pairs an ML-DSA half with its classical half, refusing any other
    /// combination than the two the draft defines.
    fn composite(mldsa: MlDsa, classical: AgentKey) -> Result<AgentKey, KeyError> {
        let paired = match (mldsa.level(), &classical.inner) {
            (Level::MlDsa44, Inner::Ed25519 { .. }) => true,
            (Level::MlDsa87, Inner::Ecdsa { curve, .. }) => *curve == Curve::P384,
            _ => false,
        };
        if !paired {
            return Err(KeyError::BadKey);
        }
        Ok(AgentKey {
            inner: Inner::Composite {
                mldsa,
                classical: Box::new(classical),
            },
        })
    }

    /// Reads a private key: OpenSSH (`OPENSSH PRIVATE KEY`, encrypted or
    /// not), or unencrypted PEM `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY`
    /// (PKCS#1) and `EC PRIVATE KEY` (SEC1).
    pub fn from_private_text(text: &str, passphrase: Option<&str>) -> Result<AgentKey, KeyError> {
        let pem = openssh::pem_find(text, |l| {
            matches!(
                l,
                OPENSSH_LABEL
                    | "PRIVATE KEY"
                    | "RSA PRIVATE KEY"
                    | "EC PRIVATE KEY"
                    | "ENCRYPTED PRIVATE KEY"
            )
        })?
        .ok_or(KeyError::Unsupported("no private key block found"))?;
        if pem.encrypted_headers || pem.label == "ENCRYPTED PRIVATE KEY" {
            return Err(KeyError::Unsupported("encrypted PEM key"));
        }
        match pem.label.as_str() {
            OPENSSH_LABEL => Self::from_openssh_bin(&pem.der, passphrase),
            "PRIVATE KEY" => Self::from_pkcs8(&pem.der),
            "RSA PRIVATE KEY" => {
                Self::from_rsa_pair(RsaKeyPair::from_der(&pem.der).map_err(rsa_rejected)?)
            }
            _ => Self::from_sec1(&pem.der),
        }
    }

    fn from_openssh_bin(bin: &[u8], passphrase: Option<&str>) -> Result<AgentKey, KeyError> {
        let container = Container::parse(bin)?;
        let section = container.private_section(passphrase)?;
        // Mismatched check integers mean a wrong passphrase only when the
        // section was encrypted; otherwise the file is corrupt.
        let mut r = openssh::open_private_section(&section).map_err(|e| {
            if e == KeyError::BadPassphrase && !container.is_encrypted() {
                KeyError::BadKey
            } else {
                e
            }
        })?;
        let key = Self::read_openssh_fields(&mut r)?;
        openssh::close_private_section(r)?;
        if key.public_blob() != container.public {
            return Err(KeyError::BadKey);
        }
        Ok(key)
    }

    fn read_openssh_fields(r: &mut SshReader<'_>) -> Result<AgentKey, KeyError> {
        let name = r.utf8().map_err(rejected)?;
        match name {
            ED25519 => {
                let public = r.string().map_err(rejected)?;
                let private = r.string().map_err(rejected)?;
                if public.len() != 32 || private.len() != 64 || &private[32..] != public {
                    return Err(KeyError::BadKey);
                }
                let pair = Ed25519KeyPair::from_seed_and_public_key(&private[..32], public)
                    .map_err(rejected)?;
                Self::from_ed25519_pair(pair)
            }
            SSH_RSA => {
                let n = r.mpint().map_err(rejected)?;
                let e = r.mpint().map_err(rejected)?;
                let d = r.mpint().map_err(rejected)?;
                let iqmp = r.mpint().map_err(rejected)?;
                let p = r.mpint().map_err(rejected)?;
                let q = r.mpint().map_err(rejected)?;
                // Bound the sizes before any arithmetic on them.
                let bits = bit_len(n);
                if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits)
                    || d.len() > RSA_MAX_BITS / 8
                    || p.len() > RSA_MAX_BITS / 16
                    || q.len() > RSA_MAX_BITS / 16
                {
                    return Err(RSA_KEY_SIZE);
                }
                let dp = crt_exponent(d, p)?;
                let dq = crt_exponent(d, q)?;
                let components = KeyPairComponents {
                    public_key: PublicKeyComponents { n, e },
                    d,
                    p,
                    q,
                    dP: dp.as_slice(),
                    dQ: dq.as_slice(),
                    qInv: iqmp,
                };
                let pair = RsaKeyPair::from_components(&components).map_err(rsa_rejected)?;
                Self::from_rsa_pair(pair)
            }
            MLDSA44_ED25519 | MLDSA87_P384 => {
                let level = if name == MLDSA44_ED25519 {
                    Level::MlDsa44
                } else {
                    Level::MlDsa87
                };
                let public = r.string().map_err(rejected)?;
                let private = r.string().map_err(rejected)?;
                Self::from_composite_parts(level, public, private)
            }
            _ => {
                let curve = Curve::from_algorithm_name(name)
                    .ok_or(KeyError::Unsupported("OpenSSH key algorithm"))?;
                let ident = r.string().map_err(rejected)?;
                let point = r.string().map_err(rejected)?;
                let scalar = r.mpint().map_err(rejected)?;
                if ident != curve.identifier().as_bytes() {
                    return Err(KeyError::BadKey);
                }
                Self::ecdsa_from_parts(curve, point, scalar)
            }
        }
    }

    /// An ECDSA key from its public point and its private scalar (an mpint
    /// magnitude, so without leading zero bytes).
    fn ecdsa_from_parts(curve: Curve, point: &[u8], scalar: &[u8]) -> Result<AgentKey, KeyError> {
        if scalar.len() > curve.field_len() {
            return Err(KeyError::BadKey);
        }
        let mut padded = Zeroizing::new(vec![0u8; curve.field_len()]);
        padded[curve.field_len() - scalar.len()..].copy_from_slice(scalar);
        let pair = EcdsaKeyPair::from_private_key_and_public_key(curve.signing(), &padded, point)
            .map_err(rejected)?;
        Self::from_ecdsa_pair(curve, pair)
    }

    /// A composite key from its raw public and private keys (draft 4.1.1
    /// and 4.1.2): `mldsa_pk || ed25519_pk` and `mldsa_seed || ed25519_seed`,
    /// or `mldsa_pk || string Q` and `mldsa_seed || mpint d`. The ML-DSA
    /// public key must be the one the seed expands to.
    fn from_composite_parts(
        level: Level,
        public: &[u8],
        private: &[u8],
    ) -> Result<AgentKey, KeyError> {
        let n = level.public_len();
        if public.len() < n || private.len() < SEED_LEN {
            return Err(KeyError::BadKey);
        }
        let (mldsa_public, classical_public) = public.split_at(n);
        let (seed, classical_private) = private.split_at(SEED_LEN);
        let mldsa = MlDsa::from_seed(level, seed)?;
        if mldsa.public() != mldsa_public {
            return Err(KeyError::BadKey);
        }
        let classical = match level {
            Level::MlDsa44 => {
                if classical_public.len() != 32 || classical_private.len() != 32 {
                    return Err(KeyError::BadKey);
                }
                let pair =
                    Ed25519KeyPair::from_seed_and_public_key(classical_private, classical_public)
                        .map_err(rejected)?;
                Self::from_ed25519_pair(pair)?
            }
            Level::MlDsa87 => {
                let mut pr = SshReader::new(classical_public);
                let point = pr.string().map_err(rejected)?;
                pr.finish().map_err(rejected)?;
                let mut sr = SshReader::new(classical_private);
                let scalar = sr.mpint().map_err(rejected)?;
                sr.finish().map_err(rejected)?;
                Self::ecdsa_from_parts(Curve::P384, point, scalar)?
            }
        };
        Self::composite(mldsa, classical)
    }

    fn from_pkcs8(der: &[u8]) -> Result<AgentKey, KeyError> {
        if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            return Self::from_ed25519_pair(pair);
        }
        for curve in Curve::ALL {
            if let Ok(pair) = EcdsaKeyPair::from_pkcs8(curve.signing(), der) {
                return Self::from_ecdsa_pair(curve, pair);
            }
        }
        Self::from_rsa_pair(RsaKeyPair::from_pkcs8(der).map_err(rsa_rejected)?)
    }

    fn from_sec1(der: &[u8]) -> Result<AgentKey, KeyError> {
        for curve in Curve::ALL {
            if let Ok(pair) = EcdsaKeyPair::from_private_key_der(curve.signing(), der) {
                return Self::from_ecdsa_pair(curve, pair);
            }
        }
        Err(KeyError::BadKey)
    }

    fn from_ed25519_pair(pair: Ed25519KeyPair) -> Result<AgentKey, KeyError> {
        let seed_bin = pair.seed().map_err(crypto)?.as_be_bytes().map_err(crypto)?;
        let seed: [u8; 32] = seed_bin.as_ref().try_into().map_err(rejected)?;
        let seed = Zeroizing::new(seed);
        let public: [u8; 32] = pair.public_key().as_ref().try_into().map_err(rejected)?;
        Ok(AgentKey {
            inner: Inner::Ed25519 { pair, seed, public },
        })
    }

    fn from_ecdsa_pair(curve: Curve, pair: EcdsaKeyPair) -> Result<AgentKey, KeyError> {
        let bin = pair.private_key().as_be_bytes().map_err(crypto)?;
        let scalar = Zeroizing::new(bin.as_ref().to_vec());
        if scalar.len() != curve.field_len() {
            return Err(KeyError::BadKey);
        }
        let point = pair.public_key().as_ref().to_vec();
        Ok(AgentKey {
            inner: Inner::Ecdsa {
                curve,
                pair,
                scalar,
                point,
            },
        })
    }

    fn from_rsa_pair(pair: RsaKeyPair) -> Result<AgentKey, KeyError> {
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&(pair.public_modulus_len() * 8)) {
            return Err(RSA_KEY_SIZE);
        }
        let pkcs8 = pair.as_der().map_err(crypto)?;
        let pkcs1 = der::pkcs8_private_key(pkcs8.as_ref()).map_err(rejected)?;
        let parts = der::rsa_private_key(pkcs1).map_err(rejected)?;
        Ok(AgentKey {
            inner: Inner::Rsa {
                pair,
                n: parts.n,
                e: parts.e,
                d: parts.d,
                p: parts.p,
                q: parts.q,
                iqmp: parts.iqmp,
            },
        })
    }

    /// SSH algorithm name of the key: `ssh-ed25519`, `ecdsa-sha2-nistp256`,
    /// `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `ssh-rsa`,
    /// `ssh-mldsa44-ed25519` or `ssh-mldsa87-p384`.
    pub fn algorithm_name(&self) -> &'static str {
        match &self.inner {
            Inner::Ed25519 { .. } => ED25519,
            Inner::Ecdsa { curve, .. } => curve.algorithm_name(),
            Inner::Rsa { .. } => SSH_RSA,
            Inner::Composite { mldsa, .. } => mldsa.level().algorithm_name(),
        }
    }

    /// Whether the key is a post-quantum composite.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self.inner, Inner::Composite { .. })
    }

    /// Raw composite public key (draft 4.1.1.1 and 4.1.2.1).
    fn composite_public(mldsa: &MlDsa, classical: &AgentKey) -> Vec<u8> {
        let mut out = mldsa.public().to_vec();
        match &classical.inner {
            Inner::Ed25519 { public, .. } => out.extend_from_slice(public),
            Inner::Ecdsa { point, .. } => {
                let mut w = SshWriter::new();
                w.string(point);
                out.extend_from_slice(w.as_slice());
            }
            // `composite` admits only Ed25519 and ECDSA halves.
            Inner::Rsa { .. } | Inner::Composite { .. } => {}
        }
        out
    }

    /// Raw composite private key (draft 4.1.1.2 and 4.1.2.2).
    fn composite_private(mldsa: &MlDsa, classical: &AgentKey) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SEED_LEN + 4 + 1 + 66));
        out.extend_from_slice(mldsa.seed());
        match &classical.inner {
            Inner::Ed25519 { seed, .. } => out.extend_from_slice(&seed[..]),
            Inner::Ecdsa { scalar, .. } => {
                let mut w = SshWriter::with_capacity(scalar.len() + 5);
                w.mpint(scalar);
                let field = Zeroizing::new(w.into_vec());
                out.extend_from_slice(&field);
            }
            Inner::Rsa { .. } | Inner::Composite { .. } => {}
        }
        out
    }

    /// Public key blob (RFC 4253 6.6, RFC 5656 3.1, RFC 8709 4).
    pub fn public_blob(&self) -> Vec<u8> {
        let mut w = SshWriter::new();
        w.string(self.algorithm_name().as_bytes());
        match &self.inner {
            Inner::Ed25519 { public, .. } => {
                w.string(public);
            }
            Inner::Ecdsa { curve, point, .. } => {
                w.string(curve.identifier().as_bytes()).string(point);
            }
            Inner::Rsa { n, e, .. } => {
                w.mpint(e).mpint(n);
            }
            Inner::Composite { mldsa, classical } => {
                w.string(&Self::composite_public(mldsa, classical));
            }
        }
        w.into_vec()
    }

    /// One `authorized_keys` line: algorithm, base64 blob and comment (if
    /// any), without a trailing newline.
    pub fn public_openssh(&self, comment: &str) -> String {
        let mut line = format!(
            "{} {}",
            self.algorithm_name(),
            data_encoding::BASE64.encode(&self.public_blob())
        );
        if !comment.is_empty() {
            line.push(' ');
            line.push_str(comment);
        }
        line
    }

    /// `SHA256:` fingerprint, as printed by `ssh-keygen -l`.
    pub fn fingerprint(&self) -> String {
        fingerprint_of_blob(&self.public_blob())
    }

    /// The key as an unencrypted OpenSSH private key file.
    ///
    /// # Errors
    /// [`KeyError::Crypto`] if the system random generator (used for the
    /// check integers of the private section) fails.
    pub fn to_openssh_private(&self, comment: &str) -> Result<Zeroizing<String>, KeyError> {
        let mut w = SshWriter::with_capacity(self.private_fields_len());
        let initial = w.capacity();
        w.string(self.algorithm_name().as_bytes());
        match &self.inner {
            Inner::Ed25519 { seed, public, .. } => {
                let mut private = Zeroizing::new([0u8; 64]);
                private[..32].copy_from_slice(&seed[..]);
                private[32..].copy_from_slice(public);
                w.string(public).string(&private[..]);
            }
            Inner::Ecdsa {
                curve,
                scalar,
                point,
                ..
            } => {
                w.string(curve.identifier().as_bytes())
                    .string(point)
                    .mpint(scalar);
            }
            Inner::Rsa {
                n,
                e,
                d,
                p,
                q,
                iqmp,
                ..
            } => {
                w.mpint(n).mpint(e).mpint(d).mpint(iqmp).mpint(p).mpint(q);
            }
            Inner::Composite { mldsa, classical } => {
                let private = Self::composite_private(mldsa, classical);
                w.string(&Self::composite_public(mldsa, classical))
                    .string(&private);
            }
        }
        debug_assert_eq!(w.capacity(), initial, "private fields reallocated");
        let fields = Zeroizing::new(w.into_vec());
        openssh::encode_unencrypted(&self.public_blob(), &fields, comment)
    }

    /// Upper bound of the OpenSSH private key fields length, so the writer
    /// holding them never reallocates. Each field costs its length plus 4
    /// (string length) plus 1 (possible mpint sign byte).
    fn private_fields_len(&self) -> usize {
        let field = |len: usize| len + 5;
        field(self.algorithm_name().len())
            + match &self.inner {
                Inner::Ed25519 { .. } => field(32) + field(64),
                Inner::Ecdsa {
                    curve,
                    scalar,
                    point,
                    ..
                } => field(curve.identifier().len()) + field(point.len()) + field(scalar.len()),
                Inner::Rsa {
                    n,
                    e,
                    d,
                    p,
                    q,
                    iqmp,
                    ..
                } => [n.len(), e.len(), d.len(), iqmp.len(), p.len(), q.len()]
                    .into_iter()
                    .map(field)
                    .sum(),
                Inner::Composite { mldsa, classical } => {
                    let classical_private = match &classical.inner {
                        Inner::Ecdsa { scalar, .. } => field(scalar.len()),
                        _ => 32,
                    };
                    field(Self::composite_public(mldsa, classical).len())
                        + field(SEED_LEN + classical_private)
                }
            }
    }

    /// Signs `data` and returns the complete SSH signature blob. For RSA,
    /// `flags` must ask for SHA-2 (`SSH_AGENT_RSA_SHA2_256` or `_512`);
    /// other key types ignore it.
    pub fn sign(&self, data: &[u8], flags: u32) -> Result<Vec<u8>, KeyError> {
        let mut w = SshWriter::new();
        match &self.inner {
            Inner::Ed25519 { pair, .. } => {
                let sig = pair.try_sign(data).map_err(crypto)?;
                w.string(ED25519.as_bytes()).string(sig.as_ref());
            }
            Inner::Ecdsa { curve, pair, .. } => {
                let sig = pair.sign(&SystemRandom::new(), data).map_err(crypto)?;
                let (r, s) = sig.as_ref().split_at(curve.field_len());
                let mut inner = SshWriter::new();
                inner.mpint(r).mpint(s);
                w.string(curve.algorithm_name().as_bytes())
                    .string(inner.as_slice());
            }
            Inner::Rsa { pair, .. } => {
                let (name, alg): (&str, &'static dyn signature::RsaEncoding) =
                    if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                        (RSA_SHA2_256, &signature::RSA_PKCS1_SHA256)
                    } else if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                        (RSA_SHA2_512, &signature::RSA_PKCS1_SHA512)
                    } else {
                        return Err(KeyError::Unsupported("ssh-rsa with SHA-1"));
                    };
                let mut sig = vec![0u8; pair.public_modulus_len()];
                pair.sign(alg, &SystemRandom::new(), data, &mut sig)
                    .map_err(crypto)?;
                w.string(name.as_bytes()).string(&sig);
            }
            Inner::Composite { mldsa, classical } => {
                let level = mldsa.level();
                let m = composite::message_representative(level, data);
                let mut sig = mldsa.sign(&m)?;
                match &classical.inner {
                    Inner::Ed25519 { pair, .. } => {
                        sig.extend_from_slice(pair.try_sign(&m).map_err(crypto)?.as_ref());
                    }
                    Inner::Ecdsa { curve, pair, .. } => {
                        // ECDSA P-384 with SHA-384 over M', as OpenSSH does.
                        let raw = pair.sign(&SystemRandom::new(), &m).map_err(crypto)?;
                        let (r, s) = raw.as_ref().split_at(curve.field_len());
                        let mut rs = SshWriter::new();
                        rs.mpint(r).mpint(s);
                        sig.extend_from_slice(rs.as_slice());
                    }
                    Inner::Rsa { .. } | Inner::Composite { .. } => return Err(KeyError::Crypto),
                }
                w.string(level.algorithm_name().as_bytes()).string(&sig);
            }
        }
        Ok(w.into_vec())
    }
}

/// `d mod (m - 1)` for the RSA CRT exponents.
fn crt_exponent(d: &[u8], m: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    if m.is_empty() || d.is_empty() {
        return Err(KeyError::BadKey);
    }
    let mut d = BoxedUint::from_be_slice_vartime(d);
    let mut m = BoxedUint::from_be_slice_vartime(m);
    let m1 = m.wrapping_sub(BoxedUint::one());
    m.zeroize();
    // `None` only when m - 1 is zero, so nothing secret is dropped there.
    let mut modulus = NonZero::new(m1).into_option().ok_or(KeyError::BadKey)?;
    let (mut quotient, mut rem) = d.div_rem(&modulus);
    quotient.zeroize();
    d.zeroize();
    modulus.zeroize();
    let out = Zeroizing::new(rem.to_be_bytes().into_vec());
    rem.zeroize();
    Ok(out)
}

/// Whether a private key text is encrypted (OpenSSH with a cipher, or
/// encrypted PEM). Unreadable text counts as not encrypted.
pub fn is_encrypted(text: &str) -> bool {
    let Ok(Some(pem)) = openssh::pem_find(text, |l| {
        matches!(
            l,
            OPENSSH_LABEL
                | "PRIVATE KEY"
                | "RSA PRIVATE KEY"
                | "EC PRIVATE KEY"
                | "ENCRYPTED PRIVATE KEY"
        )
    }) else {
        return false;
    };
    if pem.label == OPENSSH_LABEL {
        Container::parse(&pem.der).is_ok_and(|c| c.is_encrypted())
    } else {
        pem.encrypted_headers || pem.label == "ENCRYPTED PRIVATE KEY"
    }
}

/// `SHA256:` followed by the unpadded base64 SHA-256 of a public key blob.
pub fn fingerprint_of_blob(blob: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, blob);
    format!("SHA256:{}", BASE64_NOPAD.encode(digest.as_ref()))
}

/// Verifies an SSH signature blob over `data` with a public key blob.
/// Accepts Ed25519, ECDSA P-256/384/521, `rsa-sha2-256`, `rsa-sha2-512`,
/// `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` (both halves must verify).
pub fn verify_signature(public_blob: &[u8], data: &[u8], sig_blob: &[u8]) -> Result<(), KeyError> {
    let mut key = SshReader::new(public_blob);
    let key_alg = key.utf8().map_err(rejected)?;
    let mut sig = SshReader::new(sig_blob);
    let sig_alg = sig.utf8().map_err(rejected)?;
    let sig_bytes = sig.string().map_err(rejected)?;
    sig.finish().map_err(rejected)?;

    match key_alg {
        ED25519 => {
            let public = key.string().map_err(rejected)?;
            key.finish().map_err(rejected)?;
            if sig_alg != ED25519 || public.len() != 32 {
                return Err(KeyError::BadKey);
            }
            UnparsedPublicKey::new(&signature::ED25519, public)
                .verify(data, sig_bytes)
                .map_err(crypto)
        }
        SSH_RSA => {
            let e = key.mpint().map_err(rejected)?;
            let n = key.mpint().map_err(rejected)?;
            key.finish().map_err(rejected)?;
            let alg: &signature::RsaParameters = match sig_alg {
                RSA_SHA2_256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                RSA_SHA2_512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                SSH_RSA => return Err(KeyError::Unsupported("ssh-rsa with SHA-1")),
                _ => return Err(KeyError::BadKey),
            };
            // OpenSSH accepts signatures shorter than the modulus (leading
            // zero bytes dropped) and pads them; longer ones are malformed.
            let modulus_len = n.len();
            if sig_bytes.len() > modulus_len {
                return Err(KeyError::BadKey);
            }
            let mut padded = vec![0u8; modulus_len];
            padded[modulus_len - sig_bytes.len()..].copy_from_slice(sig_bytes);
            RsaPublicKeyComponents { n, e }
                .verify(alg, data, &padded)
                .map_err(crypto)
        }
        MLDSA44_ED25519 | MLDSA87_P384 => {
            let level = if key_alg == MLDSA44_ED25519 {
                Level::MlDsa44
            } else {
                Level::MlDsa87
            };
            let public = key.string().map_err(rejected)?;
            key.finish().map_err(rejected)?;
            if sig_alg != key_alg
                || public.len() < level.public_len()
                || sig_bytes.len() < level.signature_len()
            {
                return Err(KeyError::BadKey);
            }
            let (mldsa_public, classical_public) = public.split_at(level.public_len());
            let (mldsa_sig, classical_sig) = sig_bytes.split_at(level.signature_len());
            let m = composite::message_representative(level, data);
            // Both halves are checked; either failing fails the signature.
            let pq = composite::verify_mldsa(level, mldsa_public, &m, mldsa_sig);
            let classical = match level {
                Level::MlDsa44 => {
                    if classical_public.len() != 32 || classical_sig.len() != 64 {
                        Err(KeyError::BadKey)
                    } else {
                        UnparsedPublicKey::new(&signature::ED25519, classical_public)
                            .verify(&m, classical_sig)
                            .map_err(crypto)
                    }
                }
                Level::MlDsa87 => {
                    let mut pr = SshReader::new(classical_public);
                    let point = pr.string().map_err(rejected)?;
                    pr.finish().map_err(rejected)?;
                    verify_ecdsa(Curve::P384, point, &m, classical_sig)
                }
            };
            pq.and(classical)
        }
        _ => {
            let curve = Curve::from_algorithm_name(key_alg)
                .ok_or(KeyError::Unsupported("SSH key algorithm"))?;
            let ident = key.string().map_err(rejected)?;
            let point = key.string().map_err(rejected)?;
            key.finish().map_err(rejected)?;
            if ident != curve.identifier().as_bytes() || sig_alg != key_alg {
                return Err(KeyError::BadKey);
            }
            verify_ecdsa(curve, point, data, sig_bytes)
        }
    }
}

/// Verifies an ECDSA signature given as `mpint r || mpint s`.
fn verify_ecdsa(curve: Curve, point: &[u8], data: &[u8], rs_bytes: &[u8]) -> Result<(), KeyError> {
    let mut rs = SshReader::new(rs_bytes);
    let r = rs.mpint().map_err(rejected)?;
    let s = rs.mpint().map_err(rejected)?;
    rs.finish().map_err(rejected)?;
    let n = curve.field_len();
    if r.len() > n || s.len() > n {
        return Err(KeyError::BadKey);
    }
    let mut fixed = vec![0u8; 2 * n];
    fixed[n - r.len()..n].copy_from_slice(r);
    fixed[2 * n - s.len()..].copy_from_slice(s);
    UnparsedPublicKey::new(curve.verifying(), point)
        .verify(data, &fixed)
        .map_err(crypto)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [KeyType; 8] = [
        KeyType::Ed25519,
        KeyType::EcdsaP256,
        KeyType::EcdsaP384,
        KeyType::EcdsaP521,
        KeyType::Rsa3072,
        KeyType::Rsa4096,
        KeyType::MlDsa44Ed25519,
        KeyType::MlDsa87P384,
    ];

    /// RSA generation is slow in debug builds: generate each type once.
    fn keys() -> &'static [(KeyType, AgentKey)] {
        static KEYS: std::sync::OnceLock<Vec<(KeyType, AgentKey)>> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| {
            ALL.iter()
                .map(|&t| (t, AgentKey::generate(t).unwrap()))
                .collect()
        })
    }

    fn sig_name(sig: &[u8]) -> String {
        SshReader::new(sig).utf8().unwrap().to_owned()
    }

    #[test]
    fn key_type_from_str() {
        let names = [
            "ed25519",
            "ecdsa-p256",
            "ecdsa-p384",
            "ecdsa-p521",
            "rsa-3072",
            "rsa-4096",
            "mldsa44-ed25519",
            "mldsa87-p384",
        ];
        for (name, t) in names.iter().zip(ALL) {
            assert_eq!(name.parse::<KeyType>().unwrap(), t);
        }
        assert!("rsa-2048".parse::<KeyType>().is_err());
        assert!("dsa".parse::<KeyType>().is_err());
    }

    #[test]
    fn generated_key_signs_and_verifies() {
        for (t, key) in keys() {
            let sig = key.sign(b"payload", SSH_AGENT_RSA_SHA2_512).unwrap();
            verify_signature(&key.public_blob(), b"payload", &sig)
                .unwrap_or_else(|e| panic!("{t:?}: {e}"));
            assert_eq!(
                verify_signature(&key.public_blob(), b"other", &sig),
                Err(KeyError::Crypto),
                "{t:?}"
            );
        }
    }

    #[test]
    fn algorithm_names() {
        let expected = [
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "ssh-rsa",
            "ssh-rsa",
            "ssh-mldsa44-ed25519",
            "ssh-mldsa87-p384",
        ];
        for ((_, key), name) in keys().iter().zip(expected) {
            assert_eq!(key.algorithm_name(), name);
            assert!(key.public_openssh("c").starts_with(&format!("{name} ")));
            assert!(key.public_openssh("c").ends_with(" c"));
        }
    }

    #[test]
    fn openssh_roundtrip_each_type() {
        for (t, key) in keys() {
            let text = key.to_openssh_private("comment").unwrap();
            assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
            assert!(!is_encrypted(&text));
            let back = AgentKey::from_private_text(&text, None).unwrap();
            assert_eq!(back.public_blob(), key.public_blob(), "{t:?}");
            let sig = back.sign(b"x", SSH_AGENT_RSA_SHA2_256).unwrap();
            verify_signature(&key.public_blob(), b"x", &sig).unwrap();
        }
    }

    #[test]
    fn rsa_sha1_refused() {
        let (_, key) = keys().iter().find(|(t, _)| *t == KeyType::Rsa3072).unwrap();
        assert_eq!(
            key.sign(b"x", 0),
            Err(KeyError::Unsupported("ssh-rsa with SHA-1"))
        );
        // A forged "ssh-rsa" signature blob is refused at verification too.
        let mut w = SshWriter::new();
        w.string(b"ssh-rsa").string(&[0u8; 384]);
        assert_eq!(
            verify_signature(&key.public_blob(), b"x", w.as_slice()),
            Err(KeyError::Unsupported("ssh-rsa with SHA-1"))
        );
    }

    #[test]
    fn rsa_flags_pick_hash() {
        let (_, key) = keys().iter().find(|(t, _)| *t == KeyType::Rsa3072).unwrap();
        let s256 = key.sign(b"x", SSH_AGENT_RSA_SHA2_256).unwrap();
        let s512 = key.sign(b"x", SSH_AGENT_RSA_SHA2_512).unwrap();
        assert_eq!(sig_name(&s256), "rsa-sha2-256");
        assert_eq!(sig_name(&s512), "rsa-sha2-512");
        // A signature labeled with the other hash does not verify.
        let mut forged = SshWriter::new();
        let mut r = SshReader::new(&s256);
        r.string().unwrap();
        forged.string(b"rsa-sha2-512").string(r.string().unwrap());
        assert_eq!(
            verify_signature(&key.public_blob(), b"x", forged.as_slice()),
            Err(KeyError::Crypto)
        );
    }

    #[test]
    fn ecdsa_and_ed25519_ignore_flags() {
        for (t, key) in keys()
            .iter()
            .filter(|(t, _)| !matches!(t, KeyType::Rsa3072 | KeyType::Rsa4096))
        {
            let sig = key.sign(b"x", 0).unwrap();
            assert_eq!(sig_name(&sig), key.algorithm_name(), "{t:?}");
        }
    }

    #[test]
    fn fingerprint_format() {
        for (_, key) in keys() {
            let fp = key.fingerprint();
            let b64 = fp.strip_prefix("SHA256:").unwrap();
            assert_eq!(b64.len(), 43);
            assert!(!b64.contains('='));
            assert_eq!(fp, fingerprint_of_blob(&key.public_blob()));
        }
    }

    #[test]
    fn debug_shows_no_private_material() {
        let (_, key) = &keys()[0];
        let dbg = format!("{key:?}");
        assert!(dbg.contains("ssh-ed25519"));
        assert!(dbg.contains(&key.fingerprint()));
        let Inner::Ed25519 { seed, .. } = &key.inner else {
            unreachable!()
        };
        assert!(!dbg.contains(&data_encoding::HEXLOWER.encode(&seed[..])));
        assert!(!dbg.contains("seed"));
    }

    #[test]
    fn mismatched_public_key_is_rejected() {
        let a = &keys()[0].1;
        let b = AgentKey::generate(KeyType::Ed25519).unwrap();
        // Swap the outer public blob of a's file for b's.
        let text = a.to_openssh_private("").unwrap();
        let pem = openssh::pem_find(&text, |_| true).unwrap().unwrap();
        let mut bin = pem.der.to_vec();
        let (pa, pb) = (a.public_blob(), b.public_blob());
        let at = bin
            .windows(pa.len())
            .position(|w| w == pa.as_slice())
            .unwrap();
        bin[at..at + pb.len()].copy_from_slice(&pb);
        let forged = openssh::pem_encode(OPENSSH_LABEL, &bin, 70);
        assert_eq!(
            AgentKey::from_private_text(&forged, None).err(),
            Some(KeyError::BadKey)
        );
    }

    #[test]
    fn verify_rejects_mismatched_algorithms() {
        let ed = &keys()[0].1;
        let p256 = &keys()[1].1;
        let sig = ed.sign(b"x", 0).unwrap();
        assert_eq!(
            verify_signature(&p256.public_blob(), b"x", &sig),
            Err(KeyError::BadKey)
        );
        let sig = p256.sign(b"x", 0).unwrap();
        assert_eq!(
            verify_signature(&ed.public_blob(), b"x", &sig),
            Err(KeyError::BadKey)
        );
        let mut trailing = sig.clone();
        trailing.push(0);
        assert_eq!(
            verify_signature(&p256.public_blob(), b"x", &trailing),
            Err(KeyError::BadKey)
        );
    }

    #[test]
    fn unsupported_texts() {
        assert_eq!(
            AgentKey::from_private_text("hello", None).err(),
            Some(KeyError::Unsupported("no private key block found"))
        );
        let enc =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(is_encrypted(enc));
        assert_eq!(
            AgentKey::from_private_text(enc, None).err(),
            Some(KeyError::Unsupported("encrypted PEM key"))
        );
        assert!(!is_encrypted("hello"));
    }

    #[test]
    fn pkcs8_import_of_generated_keys() {
        let ed = Ed25519KeyPair::generate().unwrap();
        let der = ed.to_pkcs8().unwrap();
        let text = openssh::pem_encode("PRIVATE KEY", der.as_ref(), 64);
        let key = AgentKey::from_private_text(&text, None).unwrap();
        assert_eq!(key.algorithm_name(), "ssh-ed25519");

        let ec = EcdsaKeyPair::generate(&signature::ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let der = ec.to_pkcs8v1().unwrap();
        let text = openssh::pem_encode("PRIVATE KEY", der.as_ref(), 64);
        let key = AgentKey::from_private_text(&text, None).unwrap();
        assert_eq!(key.algorithm_name(), "ecdsa-sha2-nistp384");

        let sec1 = ec.private_key().as_der().unwrap();
        let text = openssh::pem_encode("EC PRIVATE KEY", sec1.as_ref(), 64);
        let key = AgentKey::from_private_text(&text, None).unwrap();
        assert_eq!(key.algorithm_name(), "ecdsa-sha2-nistp384");
    }

    /// Example keys of draft-ietf-sshm-composite-sigs (appendix "Example
    /// key"): the private key in the agent format, and the public key blob.
    const DRAFT_VECTORS: [(&[u8], &[u8]); 2] = [
        (
            include_bytes!("../tests/data/composite/mldsa44_ed25519.key.bin"),
            include_bytes!("../tests/data/composite/mldsa44_ed25519.pub.bin"),
        ),
        (
            include_bytes!("../tests/data/composite/mldsa87_p384.key.bin"),
            include_bytes!("../tests/data/composite/mldsa87_p384.pub.bin"),
        ),
    ];

    fn draft_key(private: &[u8]) -> Result<AgentKey, KeyError> {
        let mut r = SshReader::new(private);
        let key = AgentKey::read_openssh_fields(&mut r)?;
        r.finish().map_err(rejected)?;
        Ok(key)
    }

    #[test]
    fn composite_draft_vectors() {
        // The 44 seed is SHA-512("Astride of a grave and a difficult birth").
        let seed = digest_seed();
        assert!(DRAFT_VECTORS[0].0.windows(64).any(|w| w == seed));
        for (private, public) in DRAFT_VECTORS {
            let key = draft_key(private).unwrap();
            assert!(key.is_post_quantum());
            assert_eq!(key.public_blob(), public);
            let sig = key.sign(b"vector", 0).unwrap();
            verify_signature(public, b"vector", &sig).unwrap();
            // Export writes the same fields back.
            let text = key.to_openssh_private("").unwrap();
            let back = AgentKey::from_private_text(&text, None).unwrap();
            assert_eq!(back.public_blob(), public);
        }
    }

    fn digest_seed() -> Vec<u8> {
        aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA512,
            b"Astride of a grave and a difficult birth",
        )
        .as_ref()
        .to_vec()
    }

    #[test]
    fn composite_import_checks_every_part() {
        for (private, _) in DRAFT_VECTORS {
            let name_len = 4 + u32::from_be_bytes(private[..4].try_into().unwrap()) as usize;
            let pub_len =
                u32::from_be_bytes(private[name_len..name_len + 4].try_into().unwrap()) as usize;
            let mldsa_pk = name_len + 4;
            let classical_pk = name_len + 4 + pub_len - 1;
            let seed = name_len + 4 + pub_len + 4;
            let classical_sk = private.len() - 1;
            // A flipped bit in the ML-DSA public key, the classical public
            // key, the ML-DSA seed or the classical private key is refused.
            for at in [mldsa_pk + 5, classical_pk, seed + 3, classical_sk] {
                let mut bad = private.to_vec();
                bad[at] ^= 1;
                assert!(draft_key(&bad).is_err(), "byte {at}");
            }
            // Truncated private part.
            let mut short = private[..private.len() - 1].to_vec();
            let len = u32::from_be_bytes(short[seed - 4..seed].try_into().unwrap()) - 1;
            short[seed - 4..seed].copy_from_slice(&len.to_be_bytes());
            assert!(draft_key(&short).is_err());
        }
    }

    #[test]
    fn composite_needs_both_halves() {
        for t in [KeyType::MlDsa44Ed25519, KeyType::MlDsa87P384] {
            let key = AgentKey::generate(t).unwrap();
            let public = key.public_blob();
            let sig = key.sign(b"data", 0).unwrap();
            let mut r = SshReader::new(&sig);
            let name = r.utf8().unwrap().to_owned();
            let body = r.string().unwrap().to_vec();
            let Inner::Composite { mldsa, classical } = &key.inner else {
                panic!("{t:?}")
            };
            let split = mldsa.level().signature_len();
            let reblob = |body: &[u8]| {
                let mut w = SshWriter::new();
                w.string(name.as_bytes()).string(body);
                w.into_vec()
            };
            // Valid ML-DSA half with a broken classical half, and the reverse.
            let mut bad = body.clone();
            let last = bad.len() - 2;
            bad[last] ^= 1;
            assert!(
                verify_signature(&public, b"data", &reblob(&bad)).is_err(),
                "{t:?}"
            );
            let mut bad = body.clone();
            bad[10] ^= 1;
            assert!(
                verify_signature(&public, b"data", &reblob(&bad)).is_err(),
                "{t:?}"
            );
            // Either half alone is refused.
            assert!(verify_signature(&public, b"data", &reblob(&body[..split])).is_err());
            assert!(verify_signature(&public, b"data", &reblob(&body[split..])).is_err());
            // The classical half does not stand as a plain classical
            // signature over the message: it signs M', not M.
            let classical_sig = classical.sign(b"data", 0).unwrap();
            assert!(verify_signature(&public, b"data", &classical_sig).is_err());
            // A composite signature under another algorithm name is refused.
            let mut w = SshWriter::new();
            w.string(classical.algorithm_name().as_bytes())
                .string(&body);
            assert_eq!(
                verify_signature(&public, b"data", &w.into_vec()),
                Err(KeyError::BadKey)
            );
            // Debug shows no private material.
            let shown = format!("{key:?}");
            assert!(shown.contains(key.algorithm_name()));
        }
    }

    #[test]
    fn crt_exponent_small_values() {
        // 1000 mod (7 - 1) = 4; 1000 mod (13 - 1) = 4; 77 mod (11 - 1) = 7.
        assert_eq!(strip(&crt_exponent(&[0x03, 0xe8], &[7]).unwrap()), vec![4]);
        assert_eq!(strip(&crt_exponent(&[0x03, 0xe8], &[13]).unwrap()), vec![4]);
        assert_eq!(strip(&crt_exponent(&[77], &[11]).unwrap()), vec![7]);
        assert_eq!(crt_exponent(&[5], &[1]), Err(KeyError::BadKey));
        assert_eq!(crt_exponent(&[5], &[]), Err(KeyError::BadKey));
    }

    /// Test-only RSA 1024 key made with ssh-keygen, in three formats.
    const RSA1024_OPENSSH: &str = include_str!("../tests/data/rsa1024_openssh");
    const RSA1024_PKCS1: &str = include_str!("../tests/data/rsa1024_pkcs1.pem");
    const RSA1024_PKCS8: &str = include_str!("../tests/data/rsa1024_pkcs8.pem");

    #[test]
    fn rsa_below_2048_bits_is_unsupported() {
        for text in [RSA1024_OPENSSH, RSA1024_PKCS1, RSA1024_PKCS8] {
            assert_eq!(
                AgentKey::from_private_text(text, None).err(),
                Some(KeyError::Unsupported("RSA key size"))
            );
        }
    }

    fn rsa_openssh_text(n: &[u8], d: &[u8], p: &[u8], q: &[u8]) -> String {
        let mut fields = SshWriter::new();
        fields
            .string(b"ssh-rsa")
            .mpint(n)
            .mpint(&[1, 0, 1])
            .mpint(d)
            .mpint(&[3])
            .mpint(p)
            .mpint(q);
        let text = openssh::encode_unencrypted(b"public", fields.as_slice(), "").unwrap();
        text.to_string()
    }

    #[test]
    fn oversized_rsa_components_are_unsupported() {
        let ok_n = vec![0xC5u8; 384];
        let cases = [
            (
                "n above 8192 bits",
                vec![0xC5u8; 1025],
                vec![7; 300],
                vec![9; 192],
                vec![9; 192],
            ),
            (
                "n below 2048 bits",
                vec![0x7F; 256],
                vec![7; 200],
                vec![9; 128],
                vec![9; 128],
            ),
            (
                "d too long",
                ok_n.clone(),
                vec![7; 1025],
                vec![9; 192],
                vec![9; 192],
            ),
            (
                "p too long",
                ok_n.clone(),
                vec![7; 300],
                vec![9; 513],
                vec![9; 192],
            ),
            (
                "q too long",
                ok_n.clone(),
                vec![7; 300],
                vec![9; 192],
                vec![9; 513],
            ),
        ];
        for (what, n, d, p, q) in cases {
            assert_eq!(
                AgentKey::from_private_text(&rsa_openssh_text(&n, &d, &p, &q), None).err(),
                Some(KeyError::Unsupported("RSA key size")),
                "{what}"
            );
        }
        // In range but inconsistent: malformed, not unsupported.
        assert_eq!(
            AgentKey::from_private_text(
                &rsa_openssh_text(&ok_n, &[7; 300], &[9; 192], &[11; 192]),
                None
            )
            .err(),
            Some(KeyError::BadKey)
        );
    }

    #[test]
    fn short_rsa_signature_is_padded() {
        let (_, key) = keys().iter().find(|(t, _)| *t == KeyType::Rsa3072).unwrap();
        let blob = key.public_blob();
        let parts = |sig: &[u8]| {
            let mut r = SshReader::new(sig);
            let name = r.string().unwrap().to_vec();
            (name, r.string().unwrap().to_vec())
        };
        let rebuild = |name: &[u8], s: &[u8]| {
            let mut w = SshWriter::new();
            w.string(name).string(s);
            w.into_vec()
        };
        // Find a signature with a leading zero byte (about 1 in 256).
        let (msg, name, raw) = (0u32..)
            .find_map(|i| {
                let msg = i.to_be_bytes();
                let (name, raw) = parts(&key.sign(&msg, SSH_AGENT_RSA_SHA2_256).unwrap());
                (raw[0] == 0).then_some((msg, name, raw))
            })
            .unwrap();
        verify_signature(&blob, &msg, &rebuild(&name, &raw)).unwrap();
        verify_signature(&blob, &msg, &rebuild(&name, &raw[1..])).unwrap();
        let mut long = vec![0u8];
        long.extend_from_slice(&raw);
        assert_eq!(
            verify_signature(&blob, &msg, &rebuild(&name, &long)),
            Err(KeyError::BadKey)
        );
    }

    #[test]
    fn crt_exponent_large_values() {
        // d = 2^64 + 5, p = 2^32 + 1: d mod 2^32 = 5.
        let d = [1u8, 0, 0, 0, 0, 0, 0, 0, 5];
        assert_eq!(strip(&crt_exponent(&d, &[1, 0, 0, 0, 1]).unwrap()), vec![5]);
    }

    fn strip(v: &[u8]) -> Vec<u8> {
        v.iter().copied().skip_while(|&b| b == 0).collect()
    }

    /// Test-only keys made with `ssh-keygen -t ed25519 -N 'pass phrase'`
    /// (`-Z aes256-ctr`, default, and `-Z aes256-gcm@openssh.com`).
    const ENCRYPTED_CTR: &str = include_str!("../tests/data/ed25519_aes256_ctr");
    const ENCRYPTED_GCM: &str = include_str!("../tests/data/ed25519_aes256_gcm");
    const ENCRYPTED_PUB: &str = include_str!("../tests/data/ed25519_encrypted.pub");

    #[test]
    fn encrypted_openssh_keys() {
        let expected = ENCRYPTED_PUB
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        for text in [ENCRYPTED_CTR, ENCRYPTED_GCM] {
            assert!(is_encrypted(text));
            assert_eq!(
                AgentKey::from_private_text(text, None).err(),
                Some(KeyError::NeedPassphrase)
            );
            assert_eq!(
                AgentKey::from_private_text(text, Some("wrong")).err(),
                Some(KeyError::BadPassphrase)
            );
            let key = AgentKey::from_private_text(text, Some("pass phrase")).unwrap();
            assert_eq!(key.public_openssh(""), expected);
        }
    }
}
