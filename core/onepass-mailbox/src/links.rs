//! Temporary share links (OP-40, spec 2026-12-04): sealed bytes under a
//! random 16 byte link id, with a life of at most 30 days, an open limit
//! of 1 to 10 counted by the server, and an owner token whose SHA-256 the
//! server keeps to answer status and revoke. Like the invite drops, no
//! signature: the id is the only key to the (opaque) bytes.
//!
//! The bytes are sealed by `onepass_core::link_share`; a hostile server
//! can withhold or count wrong, never forge content the core accepts.

use crate::MailboxError;
use crate::client::expect;
use crate::http::{self, Endpoint, Http, Method};

/// Largest sealed link, bytes.
pub const LINK_MAX: usize = 16 * 1024;
/// Bytes before the sealed link in a PUT body: owner hash, ttl, limit.
pub const LINK_PUT_HEADER: usize = 37;
/// Longest life of a link, seconds.
pub const LINK_TTL_MAX: u32 = 30 * 86_400;
/// Shortest life the server accepts, seconds.
pub const LINK_TTL_MIN: u32 = 60;
/// Most opens a link allows.
pub const LINK_OPENS_MAX: u8 = 10;

/// Why a link is or is no longer readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Active,
    Expired,
    UsedUp,
    Revoked,
}

/// What the owner reads about a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkStatus {
    pub opens: u8,
    pub max_opens: u8,
    /// Unix seconds.
    pub expires_at: i64,
    pub state: LinkState,
}

fn url(endpoint: &Endpoint, id: [u8; 16]) -> Result<String, MailboxError> {
    Ok(format!(
        "{}/v1/links/{}",
        http::base_url(endpoint)?,
        onepass_mailbox_proto::hex(&id)
    ))
}

/// The PUT body: `owner_hash || ttl (u32 BE) || max_opens || sealed`,
/// after the local checks.
pub(crate) fn put_body(
    owner_hash: &[u8; 32],
    sealed: &[u8],
    ttl_secs: u32,
    max_opens: u8,
) -> Result<Vec<u8>, MailboxError> {
    if sealed.is_empty() {
        return Err(MailboxError::Malformed("empty link"));
    }
    if sealed.len() > LINK_MAX {
        return Err(MailboxError::TooLarge);
    }
    if !(LINK_TTL_MIN..=LINK_TTL_MAX).contains(&ttl_secs) {
        return Err(MailboxError::Malformed("link ttl"));
    }
    if !(1..=LINK_OPENS_MAX).contains(&max_opens) {
        return Err(MailboxError::Malformed("link open limit"));
    }
    let mut body = Vec::with_capacity(LINK_PUT_HEADER + sealed.len());
    body.extend_from_slice(owner_hash);
    body.extend_from_slice(&ttl_secs.to_be_bytes());
    body.push(max_opens);
    body.extend_from_slice(sealed);
    Ok(body)
}

/// The 11 byte status body: opens, limit, expires_at (i64 BE), state.
pub(crate) fn decode_status(body: &[u8]) -> Result<LinkStatus, MailboxError> {
    let bad = MailboxError::Malformed("link status");
    let b: &[u8; 11] = body.try_into().map_err(|_| bad.clone())?;
    let state = match b[10] {
        0 => LinkState::Active,
        1 => LinkState::Expired,
        2 => LinkState::UsedUp,
        3 => LinkState::Revoked,
        _ => return Err(bad),
    };
    let (opens, max_opens) = (b[0], b[1]);
    if max_opens == 0 || max_opens > LINK_OPENS_MAX || opens > max_opens {
        return Err(bad);
    }
    let mut at = [0u8; 8];
    at.copy_from_slice(&b[2..10]);
    Ok(LinkStatus {
        opens,
        max_opens,
        expires_at: i64::from_be_bytes(at),
        state,
    })
}

/// `PUT /v1/links/{id}`. `Conflict` when the id is taken.
pub fn link_put(
    endpoint: &Endpoint,
    id: [u8; 16],
    owner_hash: &[u8; 32],
    sealed: &[u8],
    ttl_secs: u32,
    max_opens: u8,
) -> Result<(), MailboxError> {
    let body = put_body(owner_hash, sealed, ttl_secs, max_opens)?;
    let http = Http::new(endpoint)?;
    let headers = [("content-type", "application/octet-stream".to_string())];
    let r = http.send(Method::Put, &url(endpoint, id)?, &headers, &body, 64 * 1024)?;
    if r.status == 409 {
        return Err(MailboxError::Conflict);
    }
    let r = expect(r, &[204])?;
    if !r.body.is_empty() {
        return Err(MailboxError::Malformed("body on 204"));
    }
    Ok(())
}

/// `POST /v1/links/{id}/open`: counts one open and returns the sealed
/// bytes; `Server(NotFound)` once the link is dead.
pub fn link_open(endpoint: &Endpoint, id: [u8; 16]) -> Result<Vec<u8>, MailboxError> {
    let http = Http::new(endpoint)?;
    let r = http.send(
        Method::Post,
        &format!("{}/open", url(endpoint, id)?),
        &[],
        &[],
        LINK_MAX as u64 + 1,
    )?;
    let r = expect(r, &[200])?;
    let octets = r
        .content_type
        .as_deref()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/octet-stream"));
    if !octets || r.body.is_empty() || r.body.len() > LINK_MAX {
        return Err(MailboxError::Malformed("link body"));
    }
    Ok(r.body)
}

/// `POST /v1/links/{id}/status` with the owner token.
pub fn link_status(
    endpoint: &Endpoint,
    id: [u8; 16],
    owner_token: &[u8; 32],
) -> Result<LinkStatus, MailboxError> {
    let http = Http::new(endpoint)?;
    let headers = [("content-type", "application/octet-stream".to_string())];
    let r = http.send(
        Method::Post,
        &format!("{}/status", url(endpoint, id)?),
        &headers,
        owner_token,
        64 * 1024,
    )?;
    let r = expect(r, &[200])?;
    decode_status(&r.body)
}

/// `POST /v1/links/{id}/revoke` with the owner token. Deletes the bytes on
/// the server; again `Ok` when the link was already closed.
pub fn link_revoke(
    endpoint: &Endpoint,
    id: [u8; 16],
    owner_token: &[u8; 32],
) -> Result<(), MailboxError> {
    let http = Http::new(endpoint)?;
    let headers = [("content-type", "application/octet-stream".to_string())];
    let r = http.send(
        Method::Post,
        &format!("{}/revoke", url(endpoint, id)?),
        &headers,
        owner_token,
        64 * 1024,
    )?;
    let r = expect(r, &[204])?;
    if !r.body.is_empty() {
        return Err(MailboxError::Malformed("body on 204"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_body_layout_and_checks() {
        let b = put_body(&[1u8; 32], &[9, 9], 3600, 3).unwrap();
        assert_eq!(b.len(), LINK_PUT_HEADER + 2);
        assert_eq!(&b[..32], &[1u8; 32]);
        assert_eq!(&b[32..36], &3600u32.to_be_bytes());
        assert_eq!(b[36], 3);
        assert_eq!(&b[37..], &[9, 9]);
        assert!(put_body(&[0; 32], &[], 3600, 1).is_err());
        assert!(matches!(
            put_body(&[0; 32], &vec![0; LINK_MAX + 1], 3600, 1),
            Err(MailboxError::TooLarge)
        ));
        assert!(put_body(&[0; 32], &[1], 59, 1).is_err());
        assert!(put_body(&[0; 32], &[1], LINK_TTL_MAX + 1, 1).is_err());
        assert!(put_body(&[0; 32], &[1], 3600, 0).is_err());
        assert!(put_body(&[0; 32], &[1], 3600, 11).is_err());
    }

    #[test]
    fn status_decodes_strictly() {
        let mut b = vec![2u8, 5];
        b.extend_from_slice(&1_800_000_000i64.to_be_bytes());
        b.push(2);
        assert_eq!(
            decode_status(&b).unwrap(),
            LinkStatus {
                opens: 2,
                max_opens: 5,
                expires_at: 1_800_000_000,
                state: LinkState::UsedUp
            }
        );
        let mut bad_state = b.clone();
        bad_state[10] = 4;
        assert!(decode_status(&bad_state).is_err());
        let mut over = b.clone();
        over[0] = 6;
        assert!(decode_status(&over).is_err());
        assert!(decode_status(&b[..10]).is_err());
    }
}
