//! Post-quantum composite SSH keys (draft-ietf-sshm-composite-sigs):
//! `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`.
//!
//! Each signature holds an ML-DSA signature and a classical one, both over
//! the same message representative
//! `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`, with an empty
//! `ctx` as the draft requires in SSH. Both halves must verify.
//!
//! The ML-DSA half goes through libcrux-ml-dsa (pure ML-DSA with the label as
//! FIPS 204 context, hedged with 32 bytes from the core's random source);
//! aws-lc-rs 1.19 has no ML-DSA context parameter. The classical half stays
//! with aws-lc-rs. Only the 32-byte ML-DSA seed is kept: the expanded signing
//! key is derived for each signature and wiped right after.

use aws_lc_rs::digest;
use libcrux_ml_dsa::{MLDSASignature, MLDSAVerificationKey, ml_dsa_44, ml_dsa_87};
use onepass_core::crypto::random::fill_random;
use zeroize::{Zeroize, Zeroizing};

use crate::keys::KeyError;

/// Algorithm name of the ML-DSA-44 + Ed25519 composite.
pub const MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";
/// Algorithm name of the ML-DSA-87 + ECDSA P-384 composite.
pub const MLDSA87_P384: &str = "ssh-mldsa87-p384";

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL_44: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const LABEL_87: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// Length of an ML-DSA key generation seed (FIPS 204 xi).
pub const SEED_LEN: usize = 32;

/// ML-DSA parameter set of a composite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// ML-DSA-44, paired with Ed25519.
    MlDsa44,
    /// ML-DSA-87, paired with ECDSA P-384.
    MlDsa87,
}

impl Level {
    /// Composite label, also the ML-DSA context.
    pub fn label(self) -> &'static [u8] {
        match self {
            Level::MlDsa44 => LABEL_44,
            Level::MlDsa87 => LABEL_87,
        }
    }

    /// SSH algorithm name.
    pub fn algorithm_name(self) -> &'static str {
        match self {
            Level::MlDsa44 => MLDSA44_ED25519,
            Level::MlDsa87 => MLDSA87_P384,
        }
    }

    /// ML-DSA public key length.
    pub fn public_len(self) -> usize {
        match self {
            Level::MlDsa44 => ml_dsa_44::MLDSA44VerificationKey::len(),
            Level::MlDsa87 => ml_dsa_87::MLDSA87VerificationKey::len(),
        }
    }

    /// ML-DSA signature length.
    pub fn signature_len(self) -> usize {
        match self {
            Level::MlDsa44 => ml_dsa_44::MLDSA44Signature::len(),
            Level::MlDsa87 => ml_dsa_87::MLDSA87Signature::len(),
        }
    }
}

/// The message representative `M'` both halves sign, with an empty context.
pub fn message_representative(level: Level, message: &[u8]) -> Vec<u8> {
    let label = level.label();
    let hash = digest::digest(&digest::SHA512, message);
    let mut m = Vec::with_capacity(PREFIX.len() + label.len() + 1 + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(label);
    m.push(0);
    m.extend_from_slice(hash.as_ref());
    m
}

/// The ML-DSA half of a composite key: its seed and public key.
pub struct MlDsa {
    level: Level,
    seed: Zeroizing<[u8; SEED_LEN]>,
    public: Vec<u8>,
}

impl MlDsa {
    /// Expands a seed (FIPS 204 ML-DSA.KeyGen_internal).
    pub fn from_seed(level: Level, seed: &[u8]) -> Result<MlDsa, KeyError> {
        let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| KeyError::BadKey)?;
        let seed = Zeroizing::new(seed);
        let public = match level {
            Level::MlDsa44 => {
                let mut pair = ml_dsa_44::generate_key_pair(*seed);
                pair.signing_key.as_mut_slice().zeroize();
                pair.verification_key.as_slice().to_vec()
            }
            Level::MlDsa87 => {
                let mut pair = ml_dsa_87::generate_key_pair(*seed);
                pair.signing_key.as_mut_slice().zeroize();
                pair.verification_key.as_slice().to_vec()
            }
        };
        Ok(MlDsa {
            level,
            seed,
            public,
        })
    }

    /// A new key from the core's hedged random source.
    pub fn generate(level: Level) -> Result<MlDsa, KeyError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        fill_random(&mut *seed).map_err(|_| KeyError::Crypto)?;
        Self::from_seed(level, &*seed)
    }

    /// Parameter set.
    pub fn level(&self) -> Level {
        self.level
    }

    /// Seed, kept in the private key formats.
    pub fn seed(&self) -> &[u8] {
        &self.seed[..]
    }

    /// Raw ML-DSA public key.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// ML-DSA signature of `m_prime` with the composite label as context,
    /// hedged with fresh randomness.
    pub fn sign(&self, m_prime: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        fill_random(&mut *rnd).map_err(|_| KeyError::Crypto)?;
        let ctx = self.level.label();
        match self.level {
            Level::MlDsa44 => {
                let mut pair = ml_dsa_44::generate_key_pair(*self.seed);
                let sig = ml_dsa_44::sign(&pair.signing_key, m_prime, ctx, *rnd);
                pair.signing_key.as_mut_slice().zeroize();
                Ok(sig.map_err(|_| KeyError::Crypto)?.as_slice().to_vec())
            }
            Level::MlDsa87 => {
                let mut pair = ml_dsa_87::generate_key_pair(*self.seed);
                let sig = ml_dsa_87::sign(&pair.signing_key, m_prime, ctx, *rnd);
                pair.signing_key.as_mut_slice().zeroize();
                Ok(sig.map_err(|_| KeyError::Crypto)?.as_slice().to_vec())
            }
        }
    }
}

/// Verifies the ML-DSA half of a composite signature.
pub fn verify_mldsa(
    level: Level,
    public: &[u8],
    m_prime: &[u8],
    sig: &[u8],
) -> Result<(), KeyError> {
    let ctx = level.label();
    let ok = match level {
        Level::MlDsa44 => {
            let pk = MLDSAVerificationKey::new(public.try_into().map_err(|_| KeyError::BadKey)?);
            let sig = MLDSASignature::new(sig.try_into().map_err(|_| KeyError::BadKey)?);
            ml_dsa_44::verify(&pk, m_prime, ctx, &sig).is_ok()
        }
        Level::MlDsa87 => {
            let pk = MLDSAVerificationKey::new(public.try_into().map_err(|_| KeyError::BadKey)?);
            let sig = MLDSASignature::new(sig.try_into().map_err(|_| KeyError::BadKey)?);
            ml_dsa_87::verify(&pk, m_prime, ctx, &sig).is_ok()
        }
    };
    if ok { Ok(()) } else { Err(KeyError::Crypto) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representative_layout() {
        let m = message_representative(Level::MlDsa44, b"abc");
        assert_eq!(m.len(), 32 + 30 + 1 + 64);
        assert!(m.starts_with(b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\0"));
        assert_eq!(&m[63..], digest::digest(&digest::SHA512, b"abc").as_ref());
        let m = message_representative(Level::MlDsa87, b"");
        assert_eq!(m.len(), 32 + 33 + 1 + 64);
    }

    #[test]
    fn mldsa_half_signs_with_label_context() {
        for level in [Level::MlDsa44, Level::MlDsa87] {
            let key = MlDsa::generate(level).unwrap();
            assert_eq!(key.public().len(), level.public_len());
            let m = message_representative(level, b"payload");
            let sig = key.sign(&m).unwrap();
            assert_eq!(sig.len(), level.signature_len());
            verify_mldsa(level, key.public(), &m, &sig).unwrap();
            let other = message_representative(level, b"other");
            assert_eq!(
                verify_mldsa(level, key.public(), &other, &sig),
                Err(KeyError::Crypto)
            );
            // An empty context (plain ML-DSA) must not verify.
            let ok = match level {
                Level::MlDsa44 => ml_dsa_44::verify(
                    &MLDSAVerificationKey::new(key.public().try_into().unwrap()),
                    &m,
                    b"",
                    &MLDSASignature::new(sig.as_slice().try_into().unwrap()),
                )
                .is_ok(),
                Level::MlDsa87 => ml_dsa_87::verify(
                    &MLDSAVerificationKey::new(key.public().try_into().unwrap()),
                    &m,
                    b"",
                    &MLDSASignature::new(sig.as_slice().try_into().unwrap()),
                )
                .is_ok(),
            };
            assert!(!ok, "{level:?}");
        }
    }

    #[test]
    fn mldsa_keygen_matches_aws_lc() {
        use aws_lc_rs::signature::{
            KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
        };
        let seed = [7u8; 32];
        for (level, alg) in [
            (Level::MlDsa44, &ML_DSA_44_SIGNING),
            (Level::MlDsa87, &ML_DSA_87_SIGNING),
        ] {
            let ours = MlDsa::from_seed(level, &seed).unwrap();
            let theirs = PqdsaKeyPair::from_seed(alg, &seed).unwrap();
            assert_eq!(ours.public(), theirs.public_key().as_ref(), "{level:?}");
        }
    }

    #[test]
    fn wrong_lengths_are_bad_keys() {
        assert!(MlDsa::from_seed(Level::MlDsa44, &[0; 31]).is_err());
        let m = message_representative(Level::MlDsa44, b"x");
        assert_eq!(
            verify_mldsa(Level::MlDsa44, &[0; 10], &m, &[0; 2420]),
            Err(KeyError::BadKey)
        );
        assert_eq!(
            verify_mldsa(Level::MlDsa44, &[0; 1312], &m, &[0; 10]),
            Err(KeyError::BadKey)
        );
    }
}
