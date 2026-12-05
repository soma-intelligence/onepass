//! Organisation SSO for the apps (Business E5a, spec
//! `2026-12-04-business-e2-sso-design.md`): publish and read the signed SSO
//! configuration, verify an ID token with a JWKS the app fetched itself
//! from the IdP, attach a join proof, open an SSO session. Nothing here
//! holds or releases a vault key.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;

use onepass_core::org::{
    ORG_FORMAT, OrgId, OrgMember, SignedJoinRequest, SignedSsoConfig, SsoConfigBody, SsoJoin,
    SsoProvider, VerifiedIdentity, accept_sso_config, sign_sso_config, sso_join_nonce,
    sso_session_nonce, verify_id_token,
};
use onepass_core::{IntegrityError, crypto::random_array};
use onepass_mailbox::{CredentialKey, MailboxApi, OrgSsoServerConfig};
use onepass_mailbox_proto::CredentialRole;
use zeroize::Zeroizing;

use super::{OrgClient, Signer, access_of, lock, validation};
use crate::convert::parse_id;
use crate::error::{OnePassError, invalid};
use crate::rotation::FfiPqDeviceHalf;
use crate::session::Session;

const SSO_FILE: &str = "sso.bin";

fn sso_required() -> OnePassError {
    onepass_core::Error::from(IntegrityError::OrgSsoRequired).into()
}

#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum FfiSsoProvider {
    Google,
    Entra { tenant: String },
    Okta,
    Generic,
}

impl From<&SsoProvider> for FfiSsoProvider {
    fn from(p: &SsoProvider) -> Self {
        match p {
            SsoProvider::Google => Self::Google,
            SsoProvider::Entra { tenant } => Self::Entra {
                tenant: tenant.clone(),
            },
            SsoProvider::Okta => Self::Okta,
            SsoProvider::Generic => Self::Generic,
        }
    }
}

impl From<FfiSsoProvider> for SsoProvider {
    fn from(p: FfiSsoProvider) -> Self {
        match p {
            FfiSsoProvider::Google => Self::Google,
            FfiSsoProvider::Entra { tenant } => Self::Entra { tenant },
            FfiSsoProvider::Okta => Self::Okta,
            FfiSsoProvider::Generic => Self::Generic,
        }
    }
}

/// What an Owner or Admin sets.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FfiSsoSettings {
    pub provider: FfiSsoProvider,
    /// `https://` URL; Google's and Entra's are fixed by the provider.
    pub issuer: String,
    pub client_id: String,
    /// Lower case hostnames; sorted and deduplicated here.
    pub domains: Vec<String>,
    /// An admin accepts a join request only with a verified IdP proof.
    pub join_required: bool,
    /// 0: no online gate; else the server's session length (at most 168).
    pub session_hours: u16,
}

/// The accepted, signed configuration.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FfiSsoConfig {
    pub settings: FfiSsoSettings,
    pub seq: u64,
    pub issued_at: i64,
}

/// Who the IdP says signed in.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FfiSsoIdentity {
    pub issuer: String,
    pub subject: String,
    pub email: String,
}

impl From<VerifiedIdentity> for FfiSsoIdentity {
    fn from(v: VerifiedIdentity) -> Self {
        Self {
            issuer: v.issuer,
            subject: v.subject,
            email: v.email,
        }
    }
}

/// What the app needs to run the OIDC flow of a session.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FfiSsoSessionRequest {
    /// 16 bytes, sent back with the token.
    pub challenge: Vec<u8>,
    /// The OIDC `nonce` parameter.
    pub nonce: String,
}

/// The issuer each provider fixes, `None` for Okta and generic OIDC.
#[uniffi::export]
pub fn org_sso_issuer(provider: FfiSsoProvider) -> Option<String> {
    match provider {
        FfiSsoProvider::Google => Some(onepass_core::org::GOOGLE_ISSUER.to_string()),
        FfiSsoProvider::Entra { tenant } => Some(format!(
            "https://login.microsoftonline.com/{}/v2.0",
            tenant.to_ascii_lowercase()
        )),
        FfiSsoProvider::Okta | FfiSsoProvider::Generic => None,
    }
}

fn settings_of(b: &SsoConfigBody) -> FfiSsoSettings {
    FfiSsoSettings {
        provider: (&b.provider).into(),
        issuer: b.issuer.clone(),
        client_id: b.client_id.clone(),
        domains: b.domains.clone(),
        join_required: b.join == SsoJoin::Required,
        session_hours: b.session_hours,
    }
}

fn config_of(b: &SsoConfigBody) -> FfiSsoConfig {
    FfiSsoConfig {
        settings: settings_of(b),
        seq: b.seq,
        issued_at: b.issued_at,
    }
}

fn server_copy(b: &SsoConfigBody) -> OrgSsoServerConfig {
    let (provider, tenant) = match &b.provider {
        SsoProvider::Google => ("google", String::new()),
        SsoProvider::Entra { tenant } => ("entra", tenant.clone()),
        SsoProvider::Okta => ("okta", String::new()),
        SsoProvider::Generic => ("generic", String::new()),
    };
    OrgSsoServerConfig {
        provider: provider.into(),
        tenant,
        issuer: b.issuer.clone(),
        client_id: b.client_id.clone(),
        domains: b.domains.clone(),
        session_hours: b.session_hours,
    }
}

/// The configuration this device accepted, from `dir/sso.bin` (the
/// signed record, verified again against the pinned roster on use).
pub(crate) fn load_sso(dir: &Path) -> Result<Option<SignedSsoConfig>, OnePassError> {
    match fs::read(dir.join(SSO_FILE)) {
        Ok(b) => Ok(Some(SignedSsoConfig::decode(&b)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(OnePassError::Store),
    }
}

fn save_sso(dir: &Path, rec: &SignedSsoConfig) -> Result<(), OnePassError> {
    super::pinstore::write_file(dir, SSO_FILE, &rec.encode())
}

impl OrgClient {
    /// The accepted configuration, checked again against the pinned
    /// roster (a signer since demoted makes it unusable: fail closed).
    pub(crate) fn sso_body(&self) -> Result<Option<SsoConfigBody>, OnePassError> {
        let Some(rec) = load_sso(&self.state_dir)? else {
            return Ok(None);
        };
        let pin = self.load()?.ok_or(OnePassError::NotFound)?;
        let roster = pin.roster().ok_or(OnePassError::NotFound)?;
        Ok(Some(accept_sso_config(roster, None, &rec)?))
    }

    /// `Integrity(org_sso_required)` when the accepted configuration
    /// requires a join proof that this client has not verified for
    /// `account`; also when the stored configuration no longer verifies.
    pub(crate) fn check_join_sso(&self, account: [u8; 16]) -> Result<(), OnePassError> {
        let required = match self.sso_body() {
            Ok(Some(b)) => b.join == SsoJoin::Required,
            Ok(None) => false,
            Err(OnePassError::NotFound) => false,
            Err(e) => return Err(e),
        };
        if required && !lock(&self.sso_verified).contains_key(&account) {
            return Err(sso_required());
        }
        Ok(())
    }

    /// Makes the server's SSO gate on `m`'s roster credential follow the
    /// accepted configuration: gated when it asks for sessions
    /// (`session_hours > 0`) and `m` holds no manager role, ungated when
    /// `m` became a manager. Nothing when the org has no sessions. Best
    /// effort: false when the server refused or could not be reached.
    pub(crate) fn follow_sso_gate(&self, mailbox: &dyn MailboxApi, m: &OrgMember) -> bool {
        let Ok(Some(config)) = self.sso_body() else {
            return true;
        };
        if config.session_hours == 0 || m.mailbox_credential == [0; 32] {
            return true;
        }
        let gated = match access_of(m) {
            None => return true,
            Some((role, _)) => role != CredentialRole::Manage,
        };
        let id = CredentialKey::from_bytes(m.mailbox_credential).id();
        mailbox.set_sso_gate(id, gated).is_ok()
    }
}

#[uniffi::export]
impl OrgClient {
    /// The SSO configuration this device accepted, `None` when the org has
    /// none (or none was read yet). `NotFound` before `pin`.
    pub fn sso_config(&self) -> Result<Option<FfiSsoConfig>, OnePassError> {
        Ok(self.sso_body()?.as_ref().map(config_of))
    }

    /// Reads the org's signed SSO configuration from the server and
    /// accepts it after the stored one: signed by an Active Owner or Admin
    /// of the pinned roster, and never older (`Integrity {
    /// org_sso_rollback }`). `None` when the server has none and this
    /// device never accepted one. A server that drops a configuration this
    /// device accepted does not clear it here.
    pub fn refresh_sso(&self) -> Result<Option<FfiSsoConfig>, OnePassError> {
        let store = lock(&self.store);
        let pin = self.load()?.ok_or(OnePassError::NotFound)?;
        let roster = pin.roster().ok_or(OnePassError::NotFound)?;
        let prev = load_sso(&self.state_dir)?;
        let Some(blob) = store.mailbox().org_sso()? else {
            return Ok(prev
                .map(|r| accept_sso_config(roster, None, &r))
                .transpose()?
                .as_ref()
                .map(config_of));
        };
        let rec = SignedSsoConfig::decode(&blob)?;
        let body = accept_sso_config(roster, prev.as_ref().map(|p| &p.body), &rec)?;
        save_sso(&self.state_dir, &rec)?;
        Ok(Some(config_of(&body)))
    }

    /// Signs `settings` as the next SSO configuration (presence is the
    /// app's), stores it here, then sends it with the gate's copy to the
    /// server (manager credential). A non-Owner, non-Admin device is
    /// `Integrity { org_role_denied }`; a bad shape `InvalidInput`.
    pub fn publish_sso(
        &self,
        session: Arc<Session>,
        classical: Vec<u8>,
        pq: Arc<dyn FfiPqDeviceHalf>,
        settings: FfiSsoSettings,
        now: i64,
    ) -> Result<FfiSsoConfig, OnePassError> {
        let classical = Zeroizing::new(classical);
        let signer = Signer::of(&session, &classical, pq)?;
        let store = lock(&self.store);
        let pin = self.load()?.ok_or(OnePassError::NotFound)?;
        let roster = pin.roster().ok_or(OnePassError::NotFound)?;
        let prev = load_sso(&self.state_dir)?.map(|r| r.body);
        let mut domains: Vec<String> = settings
            .domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .collect();
        domains.sort();
        domains.dedup();
        let body = SsoConfigBody {
            format: ORG_FORMAT,
            org_id: OrgId(self.org_id),
            seq: prev.as_ref().map_or(1, |p| p.seq + 1),
            prev_hash: prev.as_ref().map_or([0; 32], SsoConfigBody::hash),
            provider: settings.provider.into(),
            issuer: settings.issuer.trim().to_string(),
            client_id: settings.client_id.trim().to_string(),
            domains,
            join: if settings.join_required {
                SsoJoin::Required
            } else {
                SsoJoin::Off
            },
            session_hours: settings.session_hours,
            issued_at: now,
        };
        let rec = sign_sso_config(body, &signer.me, &signer.keys)?;
        let accepted = accept_sso_config(roster, prev.as_ref(), &rec)?;
        store
            .mailbox()
            .set_org_sso(&rec.encode(), &server_copy(&accepted))?;
        save_sso(&self.state_dir, &rec)?;
        // Best effort: `apply_sso_gates` retries what the server missed.
        let mailbox = store.mailbox();
        for m in &roster.members {
            self.follow_sso_gate(mailbox, m);
        }
        Ok(config_of(&accepted))
    }

    /// Verifies the SSO proof of `account_id`'s join request (32 hex) with
    /// `jwks`, the IdP key set the app fetched from the configured issuer
    /// (never from the org server). On success this client remembers the
    /// identity, which an `Accept` then needs when the configuration
    /// requires it. `Integrity { org_sso_required }` without a proof or
    /// without a configuration, `{ org_sso_token }` for a bad one,
    /// `NotFound` without a verified request.
    pub fn verify_join_sso(
        &self,
        account_id: String,
        jwks: Vec<u8>,
    ) -> Result<FfiSsoIdentity, OnePassError> {
        let account = parse_id(&account_id)?;
        let config = self.sso_body()?.ok_or_else(sso_required)?;
        let mut store = lock(&self.store);
        let pin = self.load()?.ok_or(OnePassError::NotFound)?;
        let _ = self.poll_joins(&mut **store);
        let joined = lock(&self.joins)
            .verified(&pin, &account.0)
            .ok_or(OnePassError::NotFound)?;
        let id = joined.verify_sso(&jwks, &config)?;
        lock(&self.sso_verified).insert(account.0, id.clone());
        Ok(id.into())
    }

    /// Makes the SSO gate of every member with a bound credential follow
    /// the accepted configuration (as after each roster edit). Returns how
    /// many the server did not take; the app retries later. `NotFound`
    /// before `pin`.
    pub fn apply_sso_gates(&self) -> Result<u32, OnePassError> {
        let store = lock(&self.store);
        let pin = self.load()?.ok_or(OnePassError::NotFound)?;
        let roster = pin.roster().ok_or(OnePassError::NotFound)?;
        let mailbox = store.mailbox();
        let failed = roster
            .members
            .iter()
            .filter(|m| !self.follow_sso_gate(mailbox, m))
            .count();
        Ok(u32::try_from(failed).unwrap_or(u32::MAX))
    }

    /// The IdP identity this client verified for `account_id`, if any.
    pub fn join_sso_identity(
        &self,
        account_id: String,
    ) -> Result<Option<FfiSsoIdentity>, OnePassError> {
        let account = parse_id(&account_id)?;
        Ok(lock(&self.sso_verified)
            .get(&account.0)
            .cloned()
            .map(Into::into))
    }

    /// The OIDC nonce of the join request this client last posted, `None`
    /// before `post_join_request`.
    pub fn join_sso_nonce(&self) -> Option<String> {
        lock(&self.last_join)
            .as_ref()
            .map(|r| sso_join_nonce(&r.body.encode()))
    }

    /// Posts the join request this client last posted again, with
    /// `id_token` as its SSO proof (its nonce must be `join_sso_nonce`;
    /// the admin's device checks the rest). `NotFound` before
    /// `post_join_request`, `InvalidInput` for an oversized token.
    pub fn attach_join_sso_proof(&self, id_token: String) -> Result<(), OnePassError> {
        let req = lock(&self.last_join)
            .clone()
            .ok_or(OnePassError::NotFound)?;
        let with = SignedJoinRequest {
            sso_proof: id_token.into_bytes(),
            ..req
        };
        let bytes = with.encode();
        SignedJoinRequest::decode(&bytes)?;
        let mut store = lock(&self.store);
        store.put_join_request(with.body.account_id.0, bytes)?;
        *lock(&self.last_join) = Some(with);
        Ok(())
    }

    /// A fresh challenge and the OIDC nonce of an SSO session for this
    /// client's credential.
    pub fn sso_session_request(&self) -> Result<FfiSsoSessionRequest, OnePassError> {
        let challenge = random_array::<16>()?;
        let store = lock(&self.store);
        let id = store.mailbox().credential_key().id();
        Ok(FfiSsoSessionRequest {
            challenge: challenge.to_vec(),
            nonce: sso_session_nonce(&id, &challenge),
        })
    }

    /// Opens this credential's SSO session on the server with `id_token`
    /// (nonce from `sso_session_request` with the same `challenge`).
    /// Returns its end, seconds since the epoch. The server verifies the
    /// token; this device verified nothing (the gate is the server's).
    pub fn open_sso_session(
        &self,
        id_token: String,
        challenge: Vec<u8>,
    ) -> Result<i64, OnePassError> {
        let challenge: [u8; 16] = challenge
            .as_slice()
            .try_into()
            .map_err(|_| invalid("challenge"))?;
        if id_token.len() > onepass_core::org::MAX_ID_TOKEN_BYTES {
            return Err(validation("id_token", "too large"));
        }
        let store = lock(&self.store);
        Ok(store.mailbox().open_sso_session(&id_token, challenge)?)
    }
}

/// Verifies `id_token` against `jwks` and `settings` with `nonce` at `at`:
/// the app's own check of a token before it sends it anywhere.
#[uniffi::export]
pub fn org_verify_id_token(
    id_token: String,
    jwks: Vec<u8>,
    settings: FfiSsoSettings,
    nonce: String,
    at: i64,
) -> Result<FfiSsoIdentity, OnePassError> {
    let body = SsoConfigBody {
        format: ORG_FORMAT,
        org_id: OrgId([0; 16]),
        seq: 1,
        prev_hash: [0; 32],
        provider: settings.provider.into(),
        issuer: settings.issuer,
        client_id: settings.client_id,
        domains: settings.domains,
        join: SsoJoin::Off,
        session_hours: 0,
        issued_at: at,
    };
    body.check()?;
    Ok(verify_id_token(&id_token, &jwks, &body, &nonce, at)?.into())
}
