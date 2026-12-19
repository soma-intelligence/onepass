//! Configuration from the environment, and the realm master secret.
//!
//! The master secret (32 bytes) is provisioned into the TEE by the
//! platform launcher after attestation (Azure secure key release, AWS KMS
//! with an enclave attestation condition, GCP Confidential Space workload
//! identity) and handed to the server as a file. Two keys derive from it:
//! the hybrid ML-DSA-87 + Ed25519 response key clients pin, and the
//! journal state key.

use std::path::PathBuf;

use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::anchor::{Anchor, FileAnchor};

/// Seeds of the hybrid response key (v2; v1 was an Ed25519 seed alone).
pub const RESPONSE_KEY_MLDSA_INFO: &[u8] = b"onepass/realm/response-key/v2/ml-dsa";
pub const RESPONSE_KEY_ED25519_INFO: &[u8] = b"onepass/realm/response-key/v2/ed25519";
pub const STATE_KEY_INFO: &[u8] = b"onepass/realm/state-key/v1";

#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(m: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(m.into()))
}

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

pub fn derive32(master: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = Salt::new(HKDF_SHA256, &[]).extract(master);
    let mut out = Zeroizing::new([0u8; 32]);
    let info = [info];
    prk.expand(&info, Len32)
        .and_then(|okm| okm.fill(&mut *out))
        .expect("hkdf 32 bytes");
    out
}

/// The realm's hybrid response key, from the master secret.
pub fn response_key(master: &[u8; 32]) -> onepass_core::crypto::sign::HybridSigningKey {
    let mut seeds = Zeroizing::new(Vec::with_capacity(64));
    seeds.extend_from_slice(&*derive32(master, RESPONSE_KEY_MLDSA_INFO));
    seeds.extend_from_slice(&*derive32(master, RESPONSE_KEY_ED25519_INFO));
    onepass_core::crypto::sign::HybridSigningKey::from_bytes(&seeds).expect("64 bytes of seeds")
}

/// Read a master secret: 32 raw bytes, or 64 hex characters.
pub fn read_master(path: &str) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let raw =
        Zeroizing::new(std::fs::read(path).map_err(|e| ConfigError(format!("secret file: {e}")))?);
    if raw.len() == 32 {
        let mut a = Zeroizing::new([0u8; 32]);
        a.copy_from_slice(&raw);
        return Ok(a);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| ConfigError("secret file: neither 32 bytes nor hex".into()))?
        .trim();
    let bytes = Zeroizing::new(
        HEXLOWER
            .decode(text.to_ascii_lowercase().as_bytes())
            .map_err(|_| ConfigError("secret file: neither 32 bytes nor hex".into()))?,
    );
    if bytes.len() != 32 {
        return err("secret file: expected 32 bytes");
    }
    let mut a = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&bytes);
    Ok(a)
}

pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

pub struct Config {
    pub listen: String,
    pub data_dir: PathBuf,
    pub secret_file: String,
    /// 16 bytes, as in the pinned realm list.
    pub realm_id: [u8; 16],
    pub limit: u8,
    pub tls: Option<TlsFiles>,
    pub anchor: String,
    pub max_records: usize,
    pub workers: usize,
}

impl Config {
    /// Read the configuration through `get` (the environment in `main`).
    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, ConfigError> {
        let need = |k: &str| get(k).ok_or_else(|| ConfigError(format!("{k} is required")));
        let realm_id_hex = need("REALM_ID")?;
        let id = HEXLOWER
            .decode(realm_id_hex.to_ascii_lowercase().as_bytes())
            .map_err(|_| ConfigError("REALM_ID: hex expected".into()))?;
        let realm_id: [u8; 16] = id
            .as_slice()
            .try_into()
            .map_err(|_| ConfigError("REALM_ID: 16 bytes (32 hex characters) expected".into()))?;
        let tls = match (get("REALM_TLS_CERT"), get("REALM_TLS_KEY")) {
            (Some(c), Some(k)) => Some(TlsFiles {
                cert: c.into(),
                key: k.into(),
            }),
            (None, None) => None,
            _ => return err("REALM_TLS_CERT and REALM_TLS_KEY go together"),
        };
        if tls.is_none() && get("REALM_INSECURE_HTTP").as_deref() != Some("1") {
            return err(
                "TLS is required: set REALM_TLS_CERT and REALM_TLS_KEY (REALM_INSECURE_HTTP=1 only for local tests)",
            );
        }
        let num = |k: &str, d: usize| -> Result<usize, ConfigError> {
            match get(k) {
                None => Ok(d),
                Some(v) => v
                    .parse()
                    .map_err(|_| ConfigError(format!("{k}: number expected"))),
            }
        };
        let limit = num("REALM_LIMIT", 10)?;
        if !(1..=255).contains(&limit) {
            return err("REALM_LIMIT: 1 to 255");
        }
        Ok(Config {
            listen: get("REALM_LISTEN").unwrap_or_else(|| "0.0.0.0:8443".into()),
            data_dir: need("REALM_DATA_DIR")?.into(),
            secret_file: need("REALM_SECRET_FILE")?,
            realm_id,
            limit: limit as u8,
            tls,
            anchor: need("REALM_ANCHOR")?,
            max_records: num("REALM_MAX_RECORDS", 100_000)?,
            workers: num("REALM_WORKERS", 16)?.clamp(1, 256),
        })
    }

    /// The anchor named by `REALM_ANCHOR`. Only `file:<path>` is built in;
    /// the cloud anchors plug in through the [`Anchor`] trait (see
    /// `realm/README.md`).
    pub fn open_anchor(&self) -> Result<Box<dyn Anchor>, ConfigError> {
        match self.anchor.strip_prefix("file:") {
            Some(p) if !p.is_empty() => Ok(Box::new(FileAnchor::new(p))),
            _ => err("REALM_ANCHOR: only file:<path> is built in"),
        }
    }
}
