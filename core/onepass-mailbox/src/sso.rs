//! Organisation SSO routes (Business E5a, spec
//! `2026-12-04-business-e2-sso-design.md` 3.5). JSON bodies and answers
//! (enterprise spec 7.6: JSON for administration), signed like every
//! mailbox route; errors stay postcard `ErrorBody`s.
//!
//! The server keeps two things per org mailbox: the signed configuration
//! as an opaque blob (clients verify it themselves, never the JSON), and
//! the plain fields its session gate reads.

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};

use crate::MailboxError;
use crate::client::{MailboxClient, expect};
use crate::http::Method;
use onepass_mailbox_proto::CredentialId;

/// Largest signed configuration blob sent or accepted.
pub const SSO_BLOB_MAX: usize = 64 * 1024;

/// What the server's gate reads. Mirrors the signed configuration; a
/// server that lies here can only skip a gate it could skip anyway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgSsoServerConfig {
    /// `google`, `entra`, `okta` or `generic`.
    pub provider: String,
    /// Entra tenant id, empty otherwise.
    pub tenant: String,
    pub issuer: String,
    pub client_id: String,
    pub domains: Vec<String>,
    pub session_hours: u16,
}

#[derive(Serialize, Deserialize)]
struct PutBody {
    signed: String,
    #[serde(flatten)]
    config: OrgSsoServerConfig,
}

#[derive(Deserialize)]
struct GetAnswer {
    signed: String,
}

#[derive(Serialize)]
struct SessionBody<'a> {
    id_token: &'a str,
    /// base64 of the 16 byte challenge the nonce commits to.
    challenge: String,
}

#[derive(Deserialize)]
struct SessionAnswer {
    expires_at: i64,
}

fn json_of<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, MailboxError> {
    serde_json::from_slice(body).map_err(|_| MailboxError::Malformed("json answer"))
}

impl MailboxClient {
    /// `GET /v1/mailboxes/{m}/org-sso`: the signed SSO configuration blob,
    /// `None` when the org has none.
    pub fn org_sso(&self) -> Result<Option<Vec<u8>>, MailboxError> {
        let target = format!("{}/org-sso", self.mailbox_path()?);
        let r = match self
            .signed(Method::Get, &target, &[])
            .and_then(|r| expect(r, &[200]))
        {
            Err(MailboxError::Server(onepass_mailbox_proto::ErrorCode::Absent)) => {
                return Ok(None);
            }
            r => r?,
        };
        let a: GetAnswer = json_of(&r.body)?;
        let blob = BASE64
            .decode(a.signed.as_bytes())
            .map_err(|_| MailboxError::Malformed("sso blob"))?;
        if blob.is_empty() || blob.len() > SSO_BLOB_MAX {
            return Err(MailboxError::Malformed("sso blob"));
        }
        Ok(Some(blob))
    }

    /// `PUT /v1/mailboxes/{m}/org-sso` (manager): the signed blob and the
    /// gate's copy of its fields.
    pub fn set_org_sso(
        &self,
        signed: &[u8],
        config: &OrgSsoServerConfig,
    ) -> Result<(), MailboxError> {
        if signed.is_empty() || signed.len() > SSO_BLOB_MAX {
            return Err(MailboxError::TooLarge);
        }
        let target = format!("{}/org-sso", self.mailbox_path()?);
        let body = serde_json::to_vec(&PutBody {
            signed: BASE64.encode(signed),
            config: config.clone(),
        })
        .map_err(|_| MailboxError::Malformed("json body"))?;
        let r = expect(self.signed(Method::Put, &target, &body)?, &[204])?;
        if !r.body.is_empty() {
            return Err(MailboxError::Malformed("body on 204"));
        }
        Ok(())
    }

    /// `POST /v1/mailboxes/{m}/org-sso/session`: opens this credential's
    /// SSO session with an ID token whose nonce is
    /// `sso_session_nonce(credential id, challenge)`. Returns its end
    /// (seconds since the epoch).
    pub fn open_sso_session(
        &self,
        id_token: &str,
        challenge: [u8; 16],
    ) -> Result<i64, MailboxError> {
        let target = format!("{}/org-sso/session", self.mailbox_path()?);
        let body = serde_json::to_vec(&SessionBody {
            id_token,
            challenge: BASE64.encode(&challenge),
        })
        .map_err(|_| MailboxError::Malformed("json body"))?;
        let r = expect(self.signed(Method::Post, &target, &body)?, &[200])?;
        Ok(json_of::<SessionAnswer>(&r.body)?.expires_at)
    }
}

#[derive(Serialize)]
struct GateBody {
    gated: bool,
}

impl MailboxClient {
    /// `PUT /v1/mailboxes/{m}/org-sso/gate/{c}` (manager): gate or ungate
    /// another credential of the org mailbox.
    pub fn set_sso_gate(&self, credential: CredentialId, gated: bool) -> Result<(), MailboxError> {
        let target = format!(
            "{}/org-sso/gate/{}",
            self.mailbox_path()?,
            onepass_mailbox_proto::hex(&credential)
        );
        let body = serde_json::to_vec(&GateBody { gated })
            .map_err(|_| MailboxError::Malformed("json body"))?;
        let r = expect(self.signed(Method::Put, &target, &body)?, &[204])?;
        if !r.body.is_empty() {
            return Err(MailboxError::Malformed("body on 204"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_body_is_flat_json() {
        let b = PutBody {
            signed: "AQ==".into(),
            config: OrgSsoServerConfig {
                provider: "okta".into(),
                tenant: String::new(),
                issuer: "https://acme.okta.com".into(),
                client_id: "c".into(),
                domains: vec!["acme.com".into()],
                session_hours: 12,
            },
        };
        let v: serde_json::Value = serde_json::to_value(&b).unwrap();
        assert_eq!(v["signed"], "AQ==");
        assert_eq!(v["issuer"], "https://acme.okta.com");
        assert_eq!(v["session_hours"], 12);
        assert_eq!(v["domains"][0], "acme.com");
    }
}
