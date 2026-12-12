//! "Watch tap to approve" (OP-42): the phone's Apple Watch as an approver
//! of the account, with the remote unlock split of the agent-ready spec
//! (section 6) and its signed, sealed messages. Nothing new in the crypto:
//!
//! - the Watch's approval keys are an `ApproverEntry` of role `Watch` under
//!   the phone's device id, in the signed approver list (revoking the phone
//!   voids it);
//! - `C_w = remote_unlock::enroll(AUK, phone, phone)` stays in the phone's
//!   keychain, `K_w` goes to the Watch in a `WatchPair` request sealed to the
//!   Watch's KEM key;
//! - an unlock is a `WatchUnlock` request with a fresh ephemeral key; one tap
//!   on the Watch answers with `K_w` wrapped to it (`seal_response`), the
//!   phone opens `C_w` and hands the AUK to the same path a Face ID unlock
//!   takes.
//!
//! The Watch has no store and no session: it keeps the phone's public card
//! (pinned at pairing over the paired-device channel), its own private keys
//! and its replay guard, and passes them in at each call.

use std::path::Path;
use std::sync::{Arc, Mutex};

use onepass_core::account::Auk;
use onepass_core::approvers::{ApproverEntry, ApproverRole};
use onepass_core::crypto::{
    HybridKemPublic, HybridKemSecret, HybridSigningKey, HybridVerifyingKey, SymmetricKey,
};
use onepass_core::remote::{
    self as core_remote, ApproverIdentity, PendingRequests, RemoteDecision, RemoteKind,
    ReplayGuard, RequestBody,
};
use onepass_core::remote_unlock;
use onepass_core::sync::SyncStore;
use onepass_core::{Error, Id, IntegrityError};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::convert::{id_hex, parse_id};
use crate::error::{OnePassError, invalid};
use crate::remote::{
    FfiApproverKeys, FfiRequestBody, FfiSealedRequest, auk_opens_account, body_to_core,
    body_to_ffi, entry_of, header, identity, integrity, locked_approvers, sealed, this_device,
    unix_now,
};
use crate::session::Session;

/// The public halves of a device's approval keys, as one blob for the
/// other side to pin.
#[derive(Serialize, Deserialize)]
struct Card {
    sign_pub: HybridVerifyingKey,
    kem_pub: HybridKemPublic,
}

fn card_of(keys: &FfiApproverKeys) -> Result<Card, OnePassError> {
    let signing = Zeroizing::new(keys.signing.clone());
    let kem = Zeroizing::new(keys.kem_secret.clone());
    Ok(Card {
        sign_pub: HybridSigningKey::from_bytes(&signing)?.verifying_key()?,
        kem_pub: HybridKemSecret::from_bytes(&kem)?.public()?,
    })
}

fn decode_card(bytes: &[u8]) -> Result<Card, OnePassError> {
    match postcard::take_from_bytes::<Card>(bytes) {
        Ok((card, [])) => Ok(card),
        _ => Err(invalid("approver card")),
    }
}

fn entry(device_id: Id, card: Card, role: ApproverRole) -> ApproverEntry {
    ApproverEntry {
        device_id,
        sign_pub: card.sign_pub,
        kem_pub: card.kem_pub,
        role,
        added_at: 0,
        retired_at: None,
    }
}

fn auk_from(bytes: Vec<u8>) -> Result<Auk, OnePassError> {
    let bytes = Zeroizing::new(bytes);
    let mut fixed = Zeroizing::new([0u8; 32]);
    if bytes.len() != fixed.len() {
        return Err(invalid("auk"));
    }
    fixed.copy_from_slice(&bytes);
    Ok(Auk::from_bytes(*fixed))
}

fn watch_refused(reason: &str) -> OnePassError {
    OnePassError::Validation {
        field: "watch_unlock".into(),
        reason: reason.into(),
    }
}

/// The public card of `keys` (no secret), for the other side to pin.
#[uniffi::export]
pub fn approver_public_card(keys: FfiApproverKeys) -> Result<Vec<u8>, OnePassError> {
    postcard::to_allocvec(&card_of(&keys)?).map_err(|_| invalid("approver card"))
}

/// Watch enrollment on the phone: `C_w` for the phone's keychain, the
/// `WatchPair` request carrying `K_w` (already wiped here), and what the
/// Watch pins (the phone's device id and public card).
#[derive(Clone, uniffi::Record)]
pub struct FfiWatchEnrollment {
    pub c: Vec<u8>,
    pub pair_request: FfiSealedRequest,
    pub host_id: String,
    pub host_card: Vec<u8>,
}

#[uniffi::export]
impl Session {
    /// Phone side, full session: list the Watch's keys (`watch_card`) as an
    /// approver of role `Watch` under this device, seal `auk` (checked
    /// against the account) under a fresh `K_w` for the pair (this phone, its
    /// Watch), and seal `K_w` to the Watch. `host_keys` are this phone's
    /// approval keys (they sign; they need not be listed).
    pub fn watch_approver_enroll(
        &self,
        host_keys: FfiApproverKeys,
        watch_card: Vec<u8>,
        auk: Vec<u8>,
    ) -> Result<FfiWatchEnrollment, OnePassError> {
        if self.is_agent_only() {
            return Err(OnePassError::Locked);
        }
        let auk = auk_from(auk)?;
        let watch = decode_card(&watch_card)?;
        let host_card =
            postcard::to_allocvec(&card_of(&host_keys)?).map_err(|_| invalid("approver card"))?;
        let me = self.with(|repo| this_device(repo))?;
        let me = identity(host_keys, me)?;
        self.with(|repo| {
            auk_opens_account(repo, &auk)?;
            repo.register_this_approver(
                watch.sign_pub.clone(),
                watch.kem_pub.clone(),
                ApproverRole::Watch,
            )?;
            let (c, k_w) = remote_unlock::enroll(&auk, me.device_id, me.device_id)?;
            let mut transfer = Zeroizing::new([0u8; 32]);
            transfer.copy_from_slice(k_w.expose());
            let body = RequestBody {
                client: "Cleon".into(),
                client_verified: true,
                action: "watch_pair".into(),
                details: Vec::new(),
                targets: Vec::new(),
                remember_allowed: false,
                strong_required: true,
                confirm_code: String::new(),
                unlock_eph_pub: None,
                transfer_key: Some(transfer),
                window_minutes: None,
            };
            let pair_request =
                self.seal_to(repo, &me, me.device_id, RemoteKind::WatchPair, &body)?;
            Ok(FfiWatchEnrollment {
                c,
                pair_request,
                host_id: id_hex(me.device_id),
                host_card: host_card.clone(),
            })
        })
    }

    /// Phone side: the Watch listed under this device stops approving (its
    /// entry is retired). The caller erases `C_w`.
    pub fn watch_approver_forget(&self) -> Result<(), OnePassError> {
        self.with(|repo| Ok(repo.retire_this_watch_approver()?))
    }

    /// Whether an active Watch is listed under this device.
    pub fn has_watch_approver(&self) -> Result<bool, OnePassError> {
        self.with(|repo| {
            let me = this_device(repo)?;
            Ok(repo
                .approvers()?
                .iter()
                .any(|e| e.device_id == me && e.role == ApproverRole::Watch))
        })
    }
}

// ---- phone side, locked

struct WatchWaiting {
    pending: PendingRequests,
    eph: HybridKemSecret,
}

/// Asks the phone's Watch to unlock the phone, before any session: the
/// approver list is read in clear and verified with the account's public
/// key. The ephemeral key of the request lives in this object only.
#[derive(uniffi::Object)]
pub struct WatchUnlocker {
    db_path: String,
    me: ApproverIdentity,
    waiting: Mutex<Option<WatchWaiting>>,
}

impl WatchUnlocker {
    fn store(&self) -> Result<SyncStore, OnePassError> {
        Ok(SyncStore::open(Path::new(&self.db_path))?)
    }
}

#[uniffi::export]
impl WatchUnlocker {
    /// `host_keys` are this phone's approval keys; the store must know this
    /// device's id (registered).
    #[uniffi::constructor]
    pub fn new(
        db_path: String,
        host_keys: FfiApproverKeys,
    ) -> Result<Arc<WatchUnlocker>, OnePassError> {
        let store = SyncStore::open(Path::new(&db_path))?;
        let device = store
            .chain_state()?
            .device_id
            .ok_or_else(|| OnePassError::Validation {
                field: "device".into(),
                reason: "unregistered".into(),
            })?;
        Ok(Arc::new(WatchUnlocker {
            db_path,
            me: identity(host_keys, device)?,
            waiting: Mutex::new(None),
        }))
    }

    /// The `WatchUnlock` request for what `body` shows (app or site, device
    /// asking), with a fresh ephemeral key. A new request replaces the one
    /// waited on. No Watch listed is `NotFound`.
    pub fn begin(&self, body: FfiRequestBody) -> Result<FfiSealedRequest, OnePassError> {
        self.begin_at(body, unix_now())
    }

    /// The Watch's answer: an approval opens `c` (`C_w`) with `K_w` and
    /// returns the AUK, for the caller to unlock with and wipe. A refusal is
    /// `Validation("watch_unlock", "denied")`; an answer after the request
    /// expired is `Integrity("remote_expired")`; a `C_w` the key no longer
    /// opens is `RemoteUnlockStale` (the caller erases it and asks to enroll
    /// again). A forged or misdirected answer is refused and the wait goes
    /// on.
    pub fn finish(&self, response_blob: Vec<u8>, c: Vec<u8>) -> Result<Vec<u8>, OnePassError> {
        self.finish_at(response_blob, c, unix_now())
    }

    /// Stop waiting (timeout, cancel): a late answer is then refused.
    pub fn cancel(&self) {
        *self.waiting.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl WatchUnlocker {
    #[doc(hidden)]
    pub fn begin_at(
        &self,
        body: FfiRequestBody,
        now: i64,
    ) -> Result<FfiSealedRequest, OnePassError> {
        let store = self.store()?;
        let approvers = locked_approvers(&store)?;
        let to = entry_of(&approvers.entries, self.me.device_id, ApproverRole::Watch)?;
        let eph = HybridKemSecret::generate()?;
        let body = body_to_core(body, Some(eph.public()?), None, None);
        let h = header(
            self.me.device_id,
            self.me.device_id,
            RemoteKind::WatchUnlock,
            approvers.device_list_seq,
            approvers.approver_list_seq,
            now,
        )?;
        let blob = core_remote::seal_request(&self.me.signing, to, h.clone(), &body)?;
        let mut pending = PendingRequests::new();
        pending.insert_header(&h);
        *self.waiting.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(WatchWaiting { pending, eph });
        Ok(sealed(&h, blob))
    }

    #[doc(hidden)]
    pub fn finish_at(
        &self,
        response_blob: Vec<u8>,
        c: Vec<u8>,
        now: i64,
    ) -> Result<Vec<u8>, OnePassError> {
        let c = Zeroizing::new(c);
        let mut slot = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        let mut waiting = slot
            .take()
            .ok_or_else(|| integrity(IntegrityError::RemoteUnknownRequest))?;
        let store = self.store()?;
        let approvers = locked_approvers(&store)?;
        let response = match core_remote::open_watch_response(
            &response_blob,
            &self.me,
            &approvers.entries,
            &mut waiting.pending,
            now,
        ) {
            Ok(r) => r,
            Err(Error::Integrity(IntegrityError::RemoteExpired)) => {
                return Err(integrity(IntegrityError::RemoteExpired));
            }
            Err(e) => {
                *slot = Some(waiting);
                return Err(e.into());
            }
        };
        drop(slot);
        if response.decision == RemoteDecision::Denied {
            return Err(watch_refused("denied"));
        }
        let k_w = core_remote::open_unlock(&response, &waiting.eph)?;
        let auk = remote_unlock::open(&c, &k_w, self.me.device_id, self.me.device_id).map_err(
            |e| match e {
                // A wrong key fails the key commitment first, a damaged envelope the AEAD.
                Error::WrongPassword
                | Error::Integrity(IntegrityError::Aead | IntegrityError::Commitment) => {
                    OnePassError::RemoteUnlockStale
                }
                other => other.into(),
            },
        )?;
        drop(k_w);
        Ok(auk.as_bytes().to_vec())
    }
}

// ---- Watch side

/// What the Watch shows of a request from its phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiWatchRequestKind {
    /// Keep the key share: the Watch becomes an approver of its phone.
    Pair,
    /// Unlock the phone.
    Unlock,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiWatchPrompt {
    pub request_id: Vec<u8>,
    pub kind: FfiWatchRequestKind,
    pub expires_at: i64,
    pub body: FfiRequestBody,
    /// The replay guard with this request recorded, for the Watch to keep.
    pub replay_guard: Vec<u8>,
}

/// The Watch's side, without any store: its own keys, the phone's pinned
/// card, the replay guard it keeps.
#[derive(uniffi::Object)]
pub struct WatchApprover {
    me: ApproverIdentity,
    host: ApproverEntry,
    approvers: Vec<ApproverEntry>,
}

#[uniffi::export]
impl WatchApprover {
    /// `host_id` and `host_card` are what the phone sent at pairing.
    #[uniffi::constructor]
    pub fn new(
        watch_keys: FfiApproverKeys,
        host_id: String,
        host_card: Vec<u8>,
    ) -> Result<Arc<WatchApprover>, OnePassError> {
        let host_id = parse_id(&host_id)?;
        let own = card_of(&watch_keys)?;
        let host = entry(host_id, decode_card(&host_card)?, ApproverRole::Phone);
        let me = identity(watch_keys, host_id)?;
        let approvers = vec![host.clone(), entry(host_id, own, ApproverRole::Watch)];
        Ok(Arc::new(WatchApprover {
            me,
            host,
            approvers,
        }))
    }

    /// Check a request from the phone (signature, recipient, expiry,
    /// replay against `replay_guard`, empty for none) and open it for
    /// display. The key share of a `WatchPair` is never returned here.
    pub fn open(
        &self,
        blob: Vec<u8>,
        replay_guard: Vec<u8>,
    ) -> Result<FfiWatchPrompt, OnePassError> {
        self.open_at(blob, replay_guard, unix_now())
    }

    /// After the tap on a `WatchPair` prompt: `K_w`, for the Watch keychain
    /// only.
    pub fn accept_pair(&self, blob: Vec<u8>) -> Result<Vec<u8>, OnePassError> {
        let (request, body) = self.reopen(&blob, unix_now())?;
        match (request.kind, body.transfer_key) {
            (RemoteKind::WatchPair, Some(k)) => Ok(k.to_vec()),
            _ => Err(invalid("remote kind")),
        }
    }

    /// The answer to a `WatchUnlock` prompt: an approval carries `k_w` (from
    /// the Watch keychain) wrapped to the request's ephemeral key; a refusal
    /// carries nothing.
    pub fn answer_unlock(
        &self,
        blob: Vec<u8>,
        approve: bool,
        k_w: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, OnePassError> {
        self.answer_at(blob, approve, k_w, unix_now())
    }
}

impl WatchApprover {
    fn reopen(
        &self,
        blob: &[u8],
        now: i64,
    ) -> Result<(core_remote::RemoteRequest, RequestBody), OnePassError> {
        let (request, body) = core_remote::open_request(
            blob,
            &self.me,
            &self.approvers,
            now,
            &mut ReplayGuard::new(),
        )?;
        if !request.kind.is_watch() {
            return Err(invalid("remote kind"));
        }
        Ok((request, body))
    }

    #[doc(hidden)]
    pub fn open_at(
        &self,
        blob: Vec<u8>,
        replay_guard: Vec<u8>,
        now: i64,
    ) -> Result<FfiWatchPrompt, OnePassError> {
        let mut guard = if replay_guard.is_empty() {
            ReplayGuard::new()
        } else {
            ReplayGuard::from_bytes(&replay_guard)?
        };
        let (request, body) =
            core_remote::open_request(&blob, &self.me, &self.approvers, now, &mut guard)?;
        let kind = match request.kind {
            RemoteKind::WatchPair => FfiWatchRequestKind::Pair,
            RemoteKind::WatchUnlock => FfiWatchRequestKind::Unlock,
            _ => return Err(invalid("remote kind")),
        };
        Ok(FfiWatchPrompt {
            request_id: request.request_id.to_vec(),
            kind,
            expires_at: request.expires_at,
            body: body_to_ffi(&body),
            replay_guard: guard.to_bytes()?,
        })
    }

    #[doc(hidden)]
    pub fn answer_at(
        &self,
        blob: Vec<u8>,
        approve: bool,
        k_w: Option<Vec<u8>>,
        now: i64,
    ) -> Result<Vec<u8>, OnePassError> {
        let (request, body) = self.reopen(&blob, now)?;
        if request.kind != RemoteKind::WatchUnlock {
            return Err(invalid("remote kind"));
        }
        let key = match (approve, k_w) {
            (true, Some(k)) => {
                let k = Zeroizing::new(k);
                let mut bytes = Zeroizing::new([0u8; 32]);
                if k.len() != bytes.len() {
                    return Err(invalid("unlock key"));
                }
                bytes.copy_from_slice(&k);
                Some(SymmetricKey::from_bytes(*bytes))
            }
            (false, _) => None,
            (true, None) => return Err(invalid("unlock key")),
        };
        let decision = if approve {
            RemoteDecision::Once
        } else {
            RemoteDecision::Denied
        };
        let eph = key.as_ref().and(body.unlock_eph_pub.as_ref());
        Ok(core_remote::seal_response(
            &self.me.signing,
            &self.host,
            &request,
            decision,
            key.as_ref(),
            eph,
            now,
        )?)
    }
}
