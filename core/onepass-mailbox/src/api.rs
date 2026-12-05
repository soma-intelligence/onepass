//! What a mailbox offers its client, as a trait: `MailboxClient` talks to a
//! real server, `testing::FakeMailboxClient` (feature `testing`) to the
//! in-memory model. The sync engine and the conformance suite take either.

use onepass_mailbox_proto::{
    Body, ChangesPage, ChildKind, CommitOp, CommitResponse, CredentialId, CredentialRole,
    MailboxCreated, MailboxId, MailboxInfo, PushKind, ServerConfig, ServerRecord,
    SignedEnrollTicket,
};

use crate::client::{ChangeFeed, FeedPage, MailboxClient};
use crate::credential::CredentialKey;
use crate::{MailboxError, blobs};

/// The client side of the mailbox API (spec 4.6). Every answer has passed
/// the client's checks before it is returned, whichever implementation
/// produced it.
pub trait MailboxApi: Send {
    /// `GET /v1/config`.
    fn server_config(&self) -> Result<ServerConfig, MailboxError>;

    /// Creates a mailbox owned by this credential and opens it.
    fn create(
        &mut self,
        invite: Option<&[u8]>,
        label: &[u8],
    ) -> Result<MailboxCreated, MailboxError>;

    fn open(&mut self, mailbox: MailboxId);

    fn mailbox(&self) -> Option<MailboxId>;

    fn credential_key(&self) -> CredentialKey;

    fn info(&self) -> Result<MailboxInfo, MailboxError>;

    /// One page of changes after `after` (spec 4.5).
    fn changes(&self, after: u64, limit: u32, full: bool) -> Result<ChangesPage, MailboxError>;

    /// The next page of a feed; the feed moves only on a page that passed.
    fn next_changes(&self, feed: &mut ChangeFeed, limit: u32) -> Result<FeedPage, MailboxError> {
        let page = self.changes(feed.after(), limit, feed.is_full())?;
        feed.advance(page)
    }

    /// One atomic batch (spec 4.6).
    fn commit(&self, ops: Vec<CommitOp>) -> Result<CommitResponse, MailboxError>;

    /// `None` when the key was never written (a tombstone is `Some`).
    fn record(&self, kind: u8, id: [u8; 16]) -> Result<Option<ServerRecord>, MailboxError>;

    /// Joins the mailbox a ticket names, then opens it.
    fn enroll(&mut self, ticket: &SignedEnrollTicket, label: &[u8]) -> Result<(), MailboxError>;

    /// Revokes a credential of the open mailbox: any one for a manager,
    /// only itself otherwise. An owner is revoked only by itself, and the
    /// last manager not at all (`Forbidden`).
    fn revoke(&self, credential: CredentialId) -> Result<(), MailboxError>;

    /// `POST /v1/mailboxes/{m}/grants` (manager only): lets `public_key` in
    /// with `role`, no ticket. `put_kinds` (write role only) limits it to
    /// those kinds and no delete. Returns the new credential's id, computed
    /// here from the key.
    fn grant(
        &self,
        public_key: [u8; 32],
        role: CredentialRole,
        put_kinds: Option<[u8; 32]>,
        label: &[u8],
    ) -> Result<CredentialId, MailboxError>;

    /// `PUT /v1/mailboxes/{m}/credentials/{c}/role` (manager only).
    fn set_role(
        &self,
        credential: CredentialId,
        role: CredentialRole,
        put_kinds: Option<[u8; 32]>,
    ) -> Result<(), MailboxError>;

    fn set_push(&self, kind: PushKind, token: &[u8]) -> Result<(), MailboxError>;

    /// `PUT /v1/mailboxes/{m}/push-targets/{tag}` (sharing spec 13.7): this
    /// device's own target under a credential several devices share, 8 per
    /// credential (`Server(Quota)` past that). `PushKind::None` with an
    /// empty token deletes it. Every target of the mailbox's credentials is
    /// woken by a commit, the author's included.
    fn set_push_target(
        &self,
        tag: [u8; 16],
        kind: PushKind,
        token: &[u8],
    ) -> Result<(), MailboxError>;

    /// `PUT /v1/mailboxes/{m}/locator` (manager only, spec D.4): adds the
    /// locator derived from the Secret Key. The mailbox keeps its two latest
    /// (old and new during a rotation), a third drops the oldest, the same
    /// one again changes nothing. Another mailbox may hold it too.
    fn set_locator(&self, locator: [u8; 16]) -> Result<(), MailboxError>;

    /// `GET /v1/mailboxes/{m}/org-sso` (Business E5a): the org's signed
    /// SSO configuration, `None` when it has none. A target without the
    /// route answers `Malformed`.
    fn org_sso(&self) -> Result<Option<Vec<u8>>, MailboxError> {
        Err(MailboxError::Malformed("org sso unsupported"))
    }

    /// `PUT /v1/mailboxes/{m}/org-sso` (manager).
    fn set_org_sso(
        &self,
        _signed: &[u8],
        _config: &crate::OrgSsoServerConfig,
    ) -> Result<(), MailboxError> {
        Err(MailboxError::Malformed("org sso unsupported"))
    }

    /// `POST /v1/mailboxes/{m}/org-sso/session`: the session's end.
    fn open_sso_session(&self, _id_token: &str, _challenge: [u8; 16]) -> Result<i64, MailboxError> {
        Err(MailboxError::Malformed("org sso unsupported"))
    }

    /// `PUT /v1/mailboxes/{m}/org-sso/gate/{c}` (manager): gate or ungate a
    /// member credential on the org's SSO session.
    fn set_sso_gate(&self, _credential: CredentialId, _gated: bool) -> Result<(), MailboxError> {
        Err(MailboxError::Malformed("org sso unsupported"))
    }

    /// `DELETE /v1/mailboxes/{m}`. A child mailbox: its owner deletes it at
    /// any time (stop sharing, the end of a transfer, sharing spec 13.8).
    /// An account mailbox: the credential that created it, still a
    /// manager, abandons it within 24 hours of its creation while it is
    /// fresh (no other credential has made a request or enrolled, at most
    /// one other exists: the unused recovery credential) and holds no live
    /// child. The losing side of a migration race (spec D.5). Anything else
    /// is `Forbidden`. Every request on it is then `Server(NotFound)`, and
    /// once the server purges it (an hour later)
    /// `Server(UnknownCredential)`: both mean the mailbox is gone.
    fn abandon(&self) -> Result<(), MailboxError>;

    /// `POST /v1/mailboxes/{m}/children`: a manager of the open account
    /// mailbox creates a child (sharing spec 13.3) whose only credential is
    /// `owner_public_key`, a fresh key, as owner and manager; the child
    /// takes plan `shared` or `contact`. The open mailbox stays open; open
    /// the child with the owner's client. Members join it through `grant`
    /// by the owner, never by enroll ticket (`Forbidden`). A child of a
    /// child, or a caller below manager, is `Forbidden`; the parent's cap of
    /// live children of that kind is `Server(Quota)`; 20 a day per parent,
    /// then `Retry` with the wait; a key some mailbox holds is
    /// `Server(Malformed)`.
    fn create_child(
        &self,
        kind: ChildKind,
        owner_public_key: [u8; 32],
        label: &[u8],
    ) -> Result<MailboxCreated, MailboxError>;

    /// `POST /v1/mailboxes/{m}/org-invites`: a manager of the open org
    /// mailbox (plan `org`, an account mailbox, not a child) mints a one-use
    /// invite of plan `managed` for a member's own account mailbox, valid
    /// `ttl_hours`. `uses` other than 1 or a ttl outside 1 to 168 hours is
    /// `Malformed` before sending; a caller below manager, or a mailbox not
    /// on plan `org`, is `Forbidden`; 200 a UTC day per org mailbox, then
    /// `Retry` with the wait. Returns the 32 byte token: the server keeps
    /// only its hash, so a lost token is lost (mint another).
    fn create_org_invite(&self, uses: u16, ttl_hours: u16) -> Result<Vec<u8>, MailboxError>;

    /// A ticket for `new_credential_pub`, valid 300 s from `now`. No request.
    fn issue_ticket(
        &self,
        new_credential_pub: CredentialKey,
        now: i64,
    ) -> Result<SignedEnrollTicket, MailboxError>;

    /// Announces the blobs and uploads those the mailbox does not hold.
    fn upload_blobs(&self, blobs: &[&[u8]]) -> Result<(), MailboxError>;

    /// The bytes of a body, a blob checked against its size and SHA-256.
    fn fetch_body(&self, body: &Body) -> Result<Vec<u8>, MailboxError>;

    /// `commit` for a batch naming blobs, re-announcing once if a blob was
    /// collected in between (spec 4.11).
    fn commit_with_blobs(
        &self,
        ops: Vec<CommitOp>,
        blobs: &[&[u8]],
    ) -> Result<CommitResponse, MailboxError> {
        blobs::commit_with_blobs(self, ops, blobs)
    }
}

impl MailboxApi for MailboxClient {
    fn server_config(&self) -> Result<ServerConfig, MailboxError> {
        MailboxClient::server_config(self)
    }

    fn create(
        &mut self,
        invite: Option<&[u8]>,
        label: &[u8],
    ) -> Result<MailboxCreated, MailboxError> {
        MailboxClient::create(self, invite, label)
    }

    fn open(&mut self, mailbox: MailboxId) {
        MailboxClient::open(self, mailbox);
    }

    fn mailbox(&self) -> Option<MailboxId> {
        MailboxClient::mailbox(self)
    }

    fn credential_key(&self) -> CredentialKey {
        MailboxClient::credential_key(self)
    }

    fn info(&self) -> Result<MailboxInfo, MailboxError> {
        MailboxClient::info(self)
    }

    fn changes(&self, after: u64, limit: u32, full: bool) -> Result<ChangesPage, MailboxError> {
        MailboxClient::changes(self, after, limit, full)
    }

    fn commit(&self, ops: Vec<CommitOp>) -> Result<CommitResponse, MailboxError> {
        MailboxClient::commit(self, ops)
    }

    fn record(&self, kind: u8, id: [u8; 16]) -> Result<Option<ServerRecord>, MailboxError> {
        MailboxClient::record(self, kind, id)
    }

    fn enroll(&mut self, ticket: &SignedEnrollTicket, label: &[u8]) -> Result<(), MailboxError> {
        MailboxClient::enroll(self, ticket, label)
    }

    fn revoke(&self, credential: CredentialId) -> Result<(), MailboxError> {
        MailboxClient::revoke(self, credential)
    }

    fn grant(
        &self,
        public_key: [u8; 32],
        role: CredentialRole,
        put_kinds: Option<[u8; 32]>,
        label: &[u8],
    ) -> Result<CredentialId, MailboxError> {
        MailboxClient::grant(self, public_key, role, put_kinds, label)
    }

    fn set_role(
        &self,
        credential: CredentialId,
        role: CredentialRole,
        put_kinds: Option<[u8; 32]>,
    ) -> Result<(), MailboxError> {
        MailboxClient::set_role(self, credential, role, put_kinds)
    }

    fn set_push(&self, kind: PushKind, token: &[u8]) -> Result<(), MailboxError> {
        MailboxClient::set_push(self, kind, token)
    }

    fn set_push_target(
        &self,
        tag: [u8; 16],
        kind: PushKind,
        token: &[u8],
    ) -> Result<(), MailboxError> {
        MailboxClient::set_push_target(self, tag, kind, token)
    }

    fn set_locator(&self, locator: [u8; 16]) -> Result<(), MailboxError> {
        MailboxClient::set_locator(self, locator)
    }

    fn org_sso(&self) -> Result<Option<Vec<u8>>, MailboxError> {
        MailboxClient::org_sso(self)
    }

    fn set_org_sso(
        &self,
        signed: &[u8],
        config: &crate::OrgSsoServerConfig,
    ) -> Result<(), MailboxError> {
        MailboxClient::set_org_sso(self, signed, config)
    }

    fn open_sso_session(&self, id_token: &str, challenge: [u8; 16]) -> Result<i64, MailboxError> {
        MailboxClient::open_sso_session(self, id_token, challenge)
    }

    fn set_sso_gate(&self, credential: CredentialId, gated: bool) -> Result<(), MailboxError> {
        MailboxClient::set_sso_gate(self, credential, gated)
    }

    fn abandon(&self) -> Result<(), MailboxError> {
        MailboxClient::abandon(self)
    }

    fn create_child(
        &self,
        kind: ChildKind,
        owner_public_key: [u8; 32],
        label: &[u8],
    ) -> Result<MailboxCreated, MailboxError> {
        MailboxClient::create_child(self, kind, owner_public_key, label)
    }

    fn create_org_invite(&self, uses: u16, ttl_hours: u16) -> Result<Vec<u8>, MailboxError> {
        MailboxClient::create_org_invite(self, uses, ttl_hours)
    }

    fn issue_ticket(
        &self,
        new_credential_pub: CredentialKey,
        now: i64,
    ) -> Result<SignedEnrollTicket, MailboxError> {
        MailboxClient::issue_ticket(self, new_credential_pub, now)
    }

    fn upload_blobs(&self, blobs: &[&[u8]]) -> Result<(), MailboxError> {
        MailboxClient::upload_blobs(self, blobs)
    }

    fn fetch_body(&self, body: &Body) -> Result<Vec<u8>, MailboxError> {
        MailboxClient::fetch_body(self, body)
    }
}

impl<T: MailboxApi + ?Sized> MailboxApi for Box<T> {
    fn server_config(&self) -> Result<ServerConfig, MailboxError> {
        (**self).server_config()
    }

    fn create(
        &mut self,
        invite: Option<&[u8]>,
        label: &[u8],
    ) -> Result<MailboxCreated, MailboxError> {
        (**self).create(invite, label)
    }

    fn open(&mut self, mailbox: MailboxId) {
        (**self).open(mailbox)
    }

    fn mailbox(&self) -> Option<MailboxId> {
        (**self).mailbox()
    }

    fn credential_key(&self) -> CredentialKey {
        (**self).credential_key()
    }

    fn info(&self) -> Result<MailboxInfo, MailboxError> {
        (**self).info()
    }

    fn changes(&self, after: u64, limit: u32, full: bool) -> Result<ChangesPage, MailboxError> {
        (**self).changes(after, limit, full)
    }

    fn next_changes(&self, feed: &mut ChangeFeed, limit: u32) -> Result<FeedPage, MailboxError> {
        (**self).next_changes(feed, limit)
    }

    fn commit(&self, ops: Vec<CommitOp>) -> Result<CommitResponse, MailboxError> {
        (**self).commit(ops)
    }

    fn record(&self, kind: u8, id: [u8; 16]) -> Result<Option<ServerRecord>, MailboxError> {
        (**self).record(kind, id)
    }

    fn enroll(&mut self, ticket: &SignedEnrollTicket, label: &[u8]) -> Result<(), MailboxError> {
        (**self).enroll(ticket, label)
    }

    fn revoke(&self, credential: CredentialId) -> Result<(), MailboxError> {
        (**self).revoke(credential)
    }

    fn grant(
        &self,
        public_key: [u8; 32],
        role: CredentialRole,
        put_kinds: Option<[u8; 32]>,
        label: &[u8],
    ) -> Result<CredentialId, MailboxError> {
        (**self).grant(public_key, role, put_kinds, label)
    }

    fn set_role(
        &self,
        credential: CredentialId,
        role: CredentialRole,
        put_kinds: Option<[u8; 32]>,
    ) -> Result<(), MailboxError> {
        (**self).set_role(credential, role, put_kinds)
    }

    fn set_push(&self, kind: PushKind, token: &[u8]) -> Result<(), MailboxError> {
        (**self).set_push(kind, token)
    }

    fn set_push_target(
        &self,
        tag: [u8; 16],
        kind: PushKind,
        token: &[u8],
    ) -> Result<(), MailboxError> {
        (**self).set_push_target(tag, kind, token)
    }

    fn set_locator(&self, locator: [u8; 16]) -> Result<(), MailboxError> {
        (**self).set_locator(locator)
    }

    fn org_sso(&self) -> Result<Option<Vec<u8>>, MailboxError> {
        (**self).org_sso()
    }

    fn set_org_sso(
        &self,
        signed: &[u8],
        config: &crate::OrgSsoServerConfig,
    ) -> Result<(), MailboxError> {
        (**self).set_org_sso(signed, config)
    }

    fn open_sso_session(&self, id_token: &str, challenge: [u8; 16]) -> Result<i64, MailboxError> {
        (**self).open_sso_session(id_token, challenge)
    }

    fn set_sso_gate(&self, credential: CredentialId, gated: bool) -> Result<(), MailboxError> {
        (**self).set_sso_gate(credential, gated)
    }

    fn abandon(&self) -> Result<(), MailboxError> {
        (**self).abandon()
    }

    fn create_child(
        &self,
        kind: ChildKind,
        owner_public_key: [u8; 32],
        label: &[u8],
    ) -> Result<MailboxCreated, MailboxError> {
        (**self).create_child(kind, owner_public_key, label)
    }

    fn create_org_invite(&self, uses: u16, ttl_hours: u16) -> Result<Vec<u8>, MailboxError> {
        (**self).create_org_invite(uses, ttl_hours)
    }

    fn issue_ticket(
        &self,
        new_credential_pub: CredentialKey,
        now: i64,
    ) -> Result<SignedEnrollTicket, MailboxError> {
        (**self).issue_ticket(new_credential_pub, now)
    }

    fn upload_blobs(&self, blobs: &[&[u8]]) -> Result<(), MailboxError> {
        (**self).upload_blobs(blobs)
    }

    fn fetch_body(&self, body: &Body) -> Result<Vec<u8>, MailboxError> {
        (**self).fetch_body(body)
    }

    fn commit_with_blobs(
        &self,
        ops: Vec<CommitOp>,
        blobs: &[&[u8]],
    ) -> Result<CommitResponse, MailboxError> {
        (**self).commit_with_blobs(ops, blobs)
    }
}
