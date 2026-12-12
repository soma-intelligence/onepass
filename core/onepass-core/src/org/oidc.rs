//! OpenID Connect ID token verification for organisation SSO (Business
//! E5a, spec `2026-12-04-business-e2-sso-design.md` 3.4). Pure: the caller
//! fetches the IdP's JWKS itself (never through the org server) and passes
//! the JSON in, with the expected nonce and the time to judge at.
//!
//! Accepted: compact JWS with `alg` RS256 (RSA 2048 to 8192 bits) or ES256
//! (P-256), a `kid` the JWKS names, no `crit`. Refused: `none`, every HMAC
//! and every other algorithm, a token over `MAX_ID_TOKEN_BYTES`, a JWKS
//! over `MAX_JWKS_BYTES`.

use data_encoding::BASE64URL_NOPAD;
use serde_json::Value;

use super::sso::{SsoConfigBody, SsoProvider};
use crate::{Error, IntegrityError, Result};

/// The largest ID token accepted (bytes of the compact form).
pub const MAX_ID_TOKEN_BYTES: usize = 8 * 1024;
/// The largest JWKS document accepted.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;
/// Clock skew allowed on `exp` and `iat`, seconds.
pub const OIDC_SKEW_SECS: i64 = 300;

/// Google's issuer; its tokens may also say it without the scheme.
pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GOOGLE_ISSUER_BARE: &str = "accounts.google.com";

/// Who the IdP says signed in, once every check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// The configured issuer (not the token's spelling of it).
    pub issuer: String,
    /// `sub`, stable per user and client at the IdP.
    pub subject: String,
    /// The address whose domain matched the config, lower case.
    pub email: String,
}

fn refused() -> Error {
    IntegrityError::OrgSsoToken.into()
}

fn b64(s: &str) -> Result<Vec<u8>> {
    BASE64URL_NOPAD.decode(s.as_bytes()).map_err(|_| refused())
}

fn json(b: &[u8]) -> Result<serde_json::Map<String, Value>> {
    match serde_json::from_slice::<Value>(b) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(refused()),
    }
}

fn str_claim<'a>(c: &'a serde_json::Map<String, Value>, k: &str) -> Option<&'a str> {
    c.get(k).and_then(Value::as_str)
}

fn int_claim(c: &serde_json::Map<String, Value>, k: &str) -> Option<i64> {
    match c.get(k)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        _ => None,
    }
}

/// `true`, or the string `"true"` some IdPs send.
fn true_claim(c: &serde_json::Map<String, Value>, k: &str) -> bool {
    matches!(c.get(k), Some(Value::Bool(true)))
        || matches!(c.get(k), Some(Value::String(s)) if s == "true")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    Rs256,
    Es256,
}

/// The key `kid` of `jwks`, for `alg`, as the verifier wants it.
fn find_key(jwks: &[u8], kid: &str, alg: Alg) -> Result<Vec<u8>> {
    if jwks.len() > MAX_JWKS_BYTES {
        return Err(refused());
    }
    let doc = json(jwks)?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(refused)?;
    for k in keys {
        let Some(k) = k.as_object() else { continue };
        if str_claim(k, "kid") != Some(kid) {
            continue;
        }
        if let Some(u) = str_claim(k, "use")
            && u != "sig"
        {
            continue;
        }
        if let Some(a) = str_claim(k, "alg") {
            let want = match alg {
                Alg::Rs256 => "RS256",
                Alg::Es256 => "ES256",
            };
            if a != want {
                continue;
            }
        }
        match (alg, str_claim(k, "kty")) {
            (Alg::Rs256, Some("RSA")) => {
                let n = b64(str_claim(k, "n").ok_or_else(refused)?)?;
                let e = b64(str_claim(k, "e").ok_or_else(refused)?)?;
                // Tagged so the RSA components cannot be read as a point.
                let mut out = Vec::with_capacity(8 + n.len() + e.len());
                out.extend_from_slice(&(n.len() as u32).to_be_bytes());
                out.extend_from_slice(&n);
                out.extend_from_slice(&e);
                return Ok(out);
            }
            (Alg::Es256, Some("EC")) => {
                if str_claim(k, "crv") != Some("P-256") {
                    continue;
                }
                let x = b64(str_claim(k, "x").ok_or_else(refused)?)?;
                let y = b64(str_claim(k, "y").ok_or_else(refused)?)?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(refused());
                }
                let mut out = Vec::with_capacity(65);
                out.push(0x04);
                out.extend_from_slice(&x);
                out.extend_from_slice(&y);
                return Ok(out);
            }
            _ => continue,
        }
    }
    Err(refused())
}

fn check_signature(alg: Alg, key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    use aws_lc_rs::signature;
    match alg {
        Alg::Rs256 => {
            let (len, rest) = key.split_at(4);
            let n_len = u32::from_be_bytes(len.try_into().map_err(|_| refused())?) as usize;
            if rest.len() < n_len {
                return Err(refused());
            }
            let (n, e) = rest.split_at(n_len);
            signature::RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .map_err(|_| refused())
        }
        Alg::Es256 => {
            if sig.len() != 64 {
                return Err(refused());
            }
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, key)
                .verify(msg, sig)
                .map_err(|_| refused())
        }
    }
}

/// A lower case hostname of 1 to 253 bytes: labels of letters, digits and
/// inner hyphens, at least two labels.
pub(crate) fn is_domain(d: &str) -> bool {
    let labels: Vec<&str> = d.split('.').collect();
    !d.is_empty()
        && d.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The domain of `addr` if it is one of `domains`, lower cased.
fn allowed_email(addr: &str, domains: &[String]) -> Option<String> {
    let addr = addr.to_ascii_lowercase();
    let (local, domain) = addr.rsplit_once('@')?;
    if local.is_empty() || !domains.iter().any(|d| d == domain) {
        return None;
    }
    Some(addr)
}

/// Verifies `token` against `jwks` and the signed SSO `config`, expecting
/// `nonce`, judged at `at` (seconds since the epoch). Any refusal is
/// `Integrity(OrgSsoToken)`, with no detail on purpose.
pub fn verify_id_token(
    token: &str,
    jwks: &[u8],
    config: &SsoConfigBody,
    nonce: &str,
    at: i64,
) -> Result<VerifiedIdentity> {
    if token.len() > MAX_ID_TOKEN_BYTES {
        return Err(refused());
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(refused());
    };
    let header = json(&b64(h)?)?;
    if header.contains_key("crit") {
        return Err(refused());
    }
    let alg = match str_claim(&header, "alg") {
        Some("RS256") => Alg::Rs256,
        Some("ES256") => Alg::Es256,
        _ => return Err(refused()),
    };
    let kid = str_claim(&header, "kid").ok_or_else(refused)?;
    let key = find_key(jwks, kid, alg)?;
    let signing_input = &token.as_bytes()[..h.len() + 1 + p.len()];
    check_signature(alg, &key, signing_input, &b64(s)?)?;

    let c = json(&b64(p)?)?;
    // Issuer: exactly the configured one (Google may drop the scheme).
    let iss = str_claim(&c, "iss").ok_or_else(refused)?;
    let iss_ok = iss == config.issuer
        || (config.provider == SsoProvider::Google && iss == GOOGLE_ISSUER_BARE);
    if !iss_ok {
        return Err(refused());
    }
    // Audience: our client id; with several audiences, azp must be ours.
    let aud_ok = match c.get("aud") {
        Some(Value::String(a)) => *a == config.client_id,
        Some(Value::Array(a)) => {
            a.iter().any(|x| x.as_str() == Some(&config.client_id))
                && (a.len() == 1 || str_claim(&c, "azp") == Some(&config.client_id))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(refused());
    }
    if let Some(azp) = str_claim(&c, "azp")
        && azp != config.client_id
    {
        return Err(refused());
    }
    let exp = int_claim(&c, "exp").ok_or_else(refused)?;
    let iat = int_claim(&c, "iat").ok_or_else(refused)?;
    if exp + OIDC_SKEW_SECS <= at || iat > at + OIDC_SKEW_SECS {
        return Err(refused());
    }
    if str_claim(&c, "nonce") != Some(nonce) {
        return Err(refused());
    }
    let subject = str_claim(&c, "sub")
        .filter(|s| !s.is_empty())
        .ok_or_else(refused)?;
    let email = match &config.provider {
        SsoProvider::Google => {
            let hd = str_claim(&c, "hd").ok_or_else(refused)?;
            if !config.domains.iter().any(|d| d == hd) || !true_claim(&c, "email_verified") {
                return Err(refused());
            }
            allowed_email(str_claim(&c, "email").ok_or_else(refused)?, &config.domains)
        }
        SsoProvider::Entra { tenant } => {
            if str_claim(&c, "tid") != Some(tenant.as_str()) {
                return Err(refused());
            }
            // The tenant is the anchor; the UPN's domain is one the tenant
            // verified. `email` is not verified by Entra, so it only
            // counts when no UPN is given.
            let addr = str_claim(&c, "preferred_username")
                .or_else(|| str_claim(&c, "upn"))
                .or_else(|| str_claim(&c, "email"))
                .ok_or_else(refused)?;
            allowed_email(addr, &config.domains)
        }
        SsoProvider::Okta | SsoProvider::Generic => {
            if !true_claim(&c, "email_verified") {
                return Err(refused());
            }
            allowed_email(str_claim(&c, "email").ok_or_else(refused)?, &config.domains)
        }
    }
    .ok_or_else(refused)?;
    Ok(VerifiedIdentity {
        issuer: config.issuer.clone(),
        subject: subject.to_owned(),
        email,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert!(is_domain("acme.com"));
        assert!(is_domain("eu.acme-corp.co.uk"));
        for bad in [
            "", "acme", "Acme.com", "-a.com", "a-.com", "a..com", "a.com.", "a_b.com",
        ] {
            assert!(!is_domain(bad), "{bad}");
        }
    }

    #[test]
    fn emails_match_whole_domains() {
        let d = vec!["acme.com".to_string()];
        assert_eq!(
            allowed_email("Alice@ACME.com", &d).as_deref(),
            Some("alice@acme.com")
        );
        assert!(allowed_email("alice@evil-acme.com", &d).is_none());
        assert!(allowed_email("alice@sub.acme.com", &d).is_none());
        assert!(allowed_email("@acme.com", &d).is_none());
        assert!(allowed_email("acme.com", &d).is_none());
    }
}
