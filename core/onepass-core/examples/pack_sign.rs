//! Signs and checks the manifests of the downloaded packs (site pack, broker
//! pack) with the hybrid ML-DSA-87 + Ed25519 key the app pins. The CI signs
//! with this tool so that the signer and the verifier are the same code.
//!
//! ```text
//! pack_sign keygen
//!     Prints a new signing key (64 bytes, base64) on stdout and its public
//!     key on stderr. Pipe stdout straight into `gh secret set`.
//! pack_sign public-key
//!     Prints the public key (2624 bytes, base64) of PACK_SIGNING_KEY.
//! pack_sign sign --kind site|broker --manifest FILE
//!     Writes FILE.sig with the key in PACK_SIGNING_KEY.
//! pack_sign verify --kind site|broker --manifest FILE --pack FILE --public-key B64
//!     Runs the app's own check (signature, size, SHA-256, version, parse).
//! ```
//!
//! Run with `cargo run --release -q -p onepass-core --example pack_sign -- ...`.

use std::process::ExitCode;

use data_encoding::BASE64;
use onepass_core::crypto::sign::{HybridSigningKey, sign_pack_manifest};
use onepass_core::{privacy::brokers, site_pack};

fn key_from_env() -> Result<HybridSigningKey, String> {
    let text = std::env::var("PACK_SIGNING_KEY").map_err(|_| "PACK_SIGNING_KEY is not set")?;
    let raw = zeroize::Zeroizing::new(
        BASE64
            .decode(text.trim().as_bytes())
            .map_err(|_| "PACK_SIGNING_KEY is not base64")?,
    );
    HybridSigningKey::from_bytes(&raw).map_err(|_| "PACK_SIGNING_KEY is not a 64-byte key".into())
}

fn public_b64(key: &HybridSigningKey) -> Result<String, String> {
    let public = key.verifying_key().map_err(|e| e.to_string())?;
    Ok(BASE64.encode(&public.to_raw()))
}

fn domain(kind: &str) -> Result<&'static [u8], String> {
    match kind {
        "site" => Ok(site_pack::MANIFEST_DOMAIN),
        "broker" => Ok(brokers::MANIFEST_DOMAIN),
        _ => Err(format!("unknown kind {kind:?}: site or broker")),
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
        .ok_or_else(|| format!("missing {name}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let key = HybridSigningKey::generate().map_err(|e| e.to_string())?;
            eprintln!("public key: {}", public_b64(&key)?);
            println!("{}", BASE64.encode(&key.to_bytes()));
            Ok(())
        }
        Some("public-key") => {
            println!("{}", public_b64(&key_from_env()?)?);
            Ok(())
        }
        Some("sign") => {
            let domain = domain(flag(args, "--kind")?)?;
            let manifest = flag(args, "--manifest")?;
            let sig = sign_pack_manifest(&key_from_env()?, domain, &read(manifest)?)
                .map_err(|e| e.to_string())?;
            std::fs::write(format!("{manifest}.sig"), sig).map_err(|e| e.to_string())
        }
        Some("verify") => {
            let kind = flag(args, "--kind")?;
            let manifest = flag(args, "--manifest")?;
            let sig = read(&format!("{manifest}.sig"))?;
            let pack = read(flag(args, "--pack")?)?;
            let public = BASE64
                .decode(flag(args, "--public-key")?.trim().as_bytes())
                .map_err(|_| "--public-key is not base64")?;
            let manifest = read(manifest)?;
            let version = match kind {
                "site" => {
                    site_pack::verify_signed(&manifest, &sig, &pack, &public).map(|p| p.version)
                }
                "broker" => {
                    brokers::verify_signed(&manifest, &sig, &pack, &public).map(|p| p.version)
                }
                _ => return Err(format!("unknown kind {kind:?}: site or broker")),
            }
            .map_err(|e| format!("the signed pack does not verify: {e}"))?;
            println!("ok: version {version}");
            Ok(())
        }
        _ => Err("usage: pack_sign keygen | public-key | sign | verify (see the source)".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pack_sign: {e}");
            ExitCode::FAILURE
        }
    }
}
