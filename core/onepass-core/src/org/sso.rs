//! The signed SSO configuration of an organisation (Business E5a, spec
//! `2026-12-04-business-e2-sso-design.md` 3.3): which IdP, which client,
//! which email domains, whether joining needs an IdP proof and whether
//! reading the org mailbox needs a live SSO session. Signed by a device of
//! an Active Owner or Admin of the pinned roster, chained by `seq` and
//! `prev_hash` like the roster. It never carries or protects a key: SSO
//! proves membership, it does not unlock a vault.

use serde::{Deserialize, Serialize};

use super::oidc::{GOOGLE_ISSUER, is_domain};
use super::{
    MAX_ORG_RECORD_BYTES, MemberState, ORG_FORMAT, ORG_SSO_DOMAIN, ORG_SSO_JOIN_PREFIX,
    ORG_SSO_SESSION_PREFIX, OrgId, Role, RosterBody, sha256,
};
use crate::crypto::HybridSignature;
use crate::device_keys::{DeviceKeys, DevicePublic};
use crate::lineage::{check_hybrid_sig, decode_strict_with};
use crate::{Error, IntegrityError, Result, ValidationError};

/// Longest issuer URL and client id accepted.
pub const MAX_SSO_FIELD_BYTES: usize = 256;
/// Most email domains one configuration lists.
pub const MAX_SSO_DOMAINS: usize = 16;
/// Longest SSO session the configuration may ask for (one week).
pub const MAX_SSO_SESSION_HOURS: u16 = 168;

/// The IdP family. Postcard enum: append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsoProvider {
    /// Google Workspace: issuer fixed, `hd` must be an allowed domain.
    Google,
    /// Microsoft Entra ID: `tid` must be `tenant` (a GUID, lower case).
    Entra { tenant: String },
    /// Okta (org or custom authorization server).
    Okta,
    /// Any other OIDC provider with verified emails.
    Generic,
}

/// Postcard enum: append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsoJoin {
    /// A join request needs no IdP proof.
    Off,
    /// An admin device accepts a join request only with a verified proof.
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoConfigBody {
    pub format: u8,
    pub org_id: OrgId,
    /// `>= 1`.
    pub seq: u64,
    /// Hash of config `seq - 1`; zero at `seq == 1`.
    pub prev_hash: [u8; 32],
    pub provider: SsoProvider,
    /// `https://` URL, no query or fragment; Google's is fixed; Entra's
    /// names the tenant.
    pub issuer: String,
    pub client_id: String,
    /// Lower case hostnames, sorted, unique, 1 to `MAX_SSO_DOMAINS`.
    pub domains: Vec<String>,
    pub join: SsoJoin,
    /// 0: no online gate; else the session length the server enforces.
    pub session_hours: u16,
    pub issued_at: i64,
}

fn bad(what: &'static str) -> Error {
    Error::InvalidFormat(what)
}

fn is_tenant(t: &str) -> bool {
    // A GUID: 8-4-4-4-12 lower case hex.
    let groups: Vec<&str> = t.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(g, n)| {
            g.len() == n
                && g.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn is_https_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty()
        && is_domain(host)
        && !u.contains(['?', '#', ' ', '@'])
        && u.bytes().all(|b| b.is_ascii_graphic())
}

impl SsoConfigBody {
    /// `postcard(self)`, the signed message.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("sso config body encodes")
    }

    /// `SHA-256(ORG_SSO_DOMAIN || postcard(self))`.
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[ORG_SSO_DOMAIN, &self.encode()])
    }

    /// Every shape rule.
    pub fn check(&self) -> Result<()> {
        if self.format != ORG_FORMAT {
            return Err(bad("sso config format"));
        }
        if self.seq == 0 || (self.seq == 1) != (self.prev_hash == [0; 32]) {
            return Err(bad("sso config chain"));
        }
        if self.issuer.len() > MAX_SSO_FIELD_BYTES || !is_https_url(&self.issuer) {
            return Err(bad("sso config issuer"));
        }
        match &self.provider {
            SsoProvider::Google if self.issuer != GOOGLE_ISSUER => {
                return Err(bad("sso config issuer"));
            }
            SsoProvider::Entra { tenant } => {
                if !is_tenant(tenant)
                    || self.issuer != format!("https://login.microsoftonline.com/{tenant}/v2.0")
                {
                    return Err(bad("sso config issuer"));
                }
            }
            _ => {}
        }
        if self.client_id.is_empty()
            || self.client_id.len() > MAX_SSO_FIELD_BYTES
            || !self.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(bad("sso config client id"));
        }
        if self.domains.is_empty()
            || self.domains.len() > MAX_SSO_DOMAINS
            || !self.domains.iter().all(|d| is_domain(d))
            || !self.domains.windows(2).all(|w| w[0] < w[1])
        {
            return Err(bad("sso config domains"));
        }
        if self.session_hours > MAX_SSO_SESSION_HOURS {
            return Err(bad("sso config session hours"));
        }
        Ok(())
    }
}

/// An SSO configuration signed by one device (its full public key inline).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSsoConfig {
    pub body: SsoConfigBody,
    pub signer: DevicePublic,
    pub sig: HybridSignature,
}

impl SignedSsoConfig {
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("signed sso config encodes")
    }

    /// Strict: size cap, whole buffer, canonical, body shape, signer key
    /// and signature lengths. No signature is checked.
    pub fn decode(b: &[u8]) -> Result<SignedSsoConfig> {
        if b.len() > MAX_ORG_RECORD_BYTES {
            return Err(bad("sso config size"));
        }
        let rec: SignedSsoConfig = decode_strict_with(b, bad("sso config"))?;
        rec.body.check()?;
        DevicePublic::decode(&rec.signer.encode()).map_err(|_| bad("sso config signer key"))?;
        check_hybrid_sig(&rec.sig)?;
        Ok(rec)
    }
}

/// Checks `body`, signs it and refuses keys that do not match `signer`.
pub fn sign_sso_config(
    body: SsoConfigBody,
    signer: &DevicePublic,
    keys: &DeviceKeys,
) -> Result<SignedSsoConfig> {
    body.check()?;
    let msg = body.encode();
    let sig = keys.sign(ORG_SSO_DOMAIN, &msg)?;
    signer
        .sign_pub
        .verify(ORG_SSO_DOMAIN, &msg, &sig)
        .map_err(|_| {
            Error::Validation(ValidationError {
                field: "sso config signer".into(),
                reason: "keys do not match the public key",
            })
        })?;
    Ok(SignedSsoConfig {
        body,
        signer: signer.clone(),
        sig,
    })
}

/// Accepts `rec` after `prev` (the config this device already accepted,
/// if any) under the pinned `roster`: same org, signed by a device the
/// roster lists for an Active member holding Owner or Admin (else
/// `OrgRoleDenied`), and the chain: `prev` itself again is accepted as is,
/// `prev.seq + 1` must name `prev`'s hash, anything older or a fork is
/// `OrgSsoRollback`. Without `prev`, any seq is accepted (first pin).
pub fn accept_sso_config(
    roster: &RosterBody,
    prev: Option<&SsoConfigBody>,
    rec: &SignedSsoConfig,
) -> Result<SsoConfigBody> {
    rec.body.check()?;
    if rec.body.org_id != roster.org_id {
        return Err(IntegrityError::WrongContext.into());
    }
    let holder = roster
        .device_holder(&rec.signer.fingerprint())
        .ok_or(IntegrityError::OrgRoleDenied)?;
    if holder.state != MemberState::Active
        || !(holder.roles.contains(Role::Owner) || holder.roles.contains(Role::Admin))
    {
        return Err(IntegrityError::OrgRoleDenied.into());
    }
    rec.signer
        .sign_pub
        .verify(ORG_SSO_DOMAIN, &rec.body.encode(), &rec.sig)?;
    if let Some(p) = prev {
        if *p == rec.body {
            return Ok(rec.body.clone());
        }
        if rec.body.seq != p.seq + 1 || rec.body.prev_hash != p.hash() {
            return Err(IntegrityError::OrgSsoRollback.into());
        }
    }
    Ok(rec.body.clone())
}

/// The OIDC nonce of a join proof: base64url (no padding) of
/// `SHA-256(ORG_SSO_JOIN_PREFIX || postcard(join request body))`.
pub fn sso_join_nonce(join_body: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(&sha256(&[ORG_SSO_JOIN_PREFIX, join_body]))
}

/// The OIDC nonce of a session request: base64url (no padding) of
/// `SHA-256(ORG_SSO_SESSION_PREFIX || credential id (16) || challenge
/// (16))`: the challenge is the client's, sent with the token; the server
/// computes the same from the signing credential.
pub fn sso_session_nonce(credential_id: &[u8; 16], challenge: &[u8; 16]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(&sha256(&[
        ORG_SSO_SESSION_PREFIX,
        credential_id,
        challenge,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn body() -> SsoConfigBody {
        SsoConfigBody {
            format: 1,
            org_id: OrgId([7; 16]),
            seq: 1,
            prev_hash: [0; 32],
            provider: SsoProvider::Okta,
            issuer: "https://acme.okta.com".into(),
            client_id: "0oa1b2c3".into(),
            domains: vec!["acme.com".into(), "acme.fr".into()],
            join: SsoJoin::Required,
            session_hours: 12,
            issued_at: 1_800_000_000,
        }
    }

    fn refused(f: impl FnOnce(&mut SsoConfigBody)) {
        let mut b = body();
        f(&mut b);
        assert!(b.check().is_err(), "{b:?}");
    }

    #[test]
    fn shape() {
        assert!(body().check().is_ok());
        refused(|b| b.format = 2);
        refused(|b| b.seq = 0);
        refused(|b| b.prev_hash = [1; 32]);
        refused(|b| b.issuer = "http://acme.okta.com".into());
        refused(|b| b.issuer = "https://acme.okta.com?x=1".into());
        refused(|b| b.issuer = "https://user@acme.okta.com".into());
        refused(|b| b.issuer = "https://".into());
        refused(|b| b.client_id = String::new());
        refused(|b| b.client_id = "a b".into());
        refused(|b| b.domains.clear());
        refused(|b| b.domains.reverse());
        refused(|b| b.domains = vec!["ACME.com".into()]);
        refused(|b| b.domains = vec!["acme.com".into(); 2]);
        refused(|b| b.session_hours = 169);
        refused(|b| b.provider = SsoProvider::Google);
        let mut g = body();
        g.provider = SsoProvider::Google;
        g.issuer = GOOGLE_ISSUER.into();
        assert!(g.check().is_ok());
        let t = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let mut e = body();
        e.provider = SsoProvider::Entra { tenant: t.into() };
        e.issuer = format!("https://login.microsoftonline.com/{t}/v2.0");
        assert!(e.check().is_ok());
        e.issuer = "https://login.microsoftonline.com/common/v2.0".into();
        assert!(e.check().is_err(), "Entra issuer must name the tenant");
        e.provider = SsoProvider::Entra {
            tenant: "common".into(),
        };
        assert!(e.check().is_err(), "tenant must be a GUID");
    }

    #[test]
    fn nonces_are_bound() {
        assert_ne!(sso_join_nonce(b"a"), sso_join_nonce(b"b"));
        assert_eq!(sso_join_nonce(b"a").len(), 43);
        assert_ne!(
            sso_session_nonce(&[1; 16], &[2; 16]),
            sso_session_nonce(&[2; 16], &[1; 16])
        );
    }
}
