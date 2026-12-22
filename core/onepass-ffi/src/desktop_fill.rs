//! The Mac fill helper's client of the bridge (spec
//! `docs/superpowers/specs/2026-11-23-mac-fill-anywhere-design.md`,
//! `BridgeClient`).
//!
//! "OnePass Fill" is a client of the app's `bridge.sock`, like the
//! browsers: the same pairing, session and encrypted channel as the
//! extension (`onepass-bridge`), the app checking the helper's code
//! signature and the helper checking the app's. The socket admits the
//! helper as the fill client, vouched by its signature: it pairs without a
//! code, and its session speaks the `desktop` context (plus `status` and
//! `unlock`) and the agent loop below, nothing else.
//!
//! The helper keeps no secret and no vault cache. The only persistent
//! value is its pairing record, opaque bytes the helper keeps in its own
//! keychain item (`FillPairingStore`). A fill asks for one field of the
//! picked login, and the value comes back in a `FfiSecretValue`, wiped on
//! drop on the Rust side.
//!
//! One connection is kept open and reused. A read (`status`, `unlock`, the
//! lists) that finds the connection closed (an idle session, an app
//! restart) opens it again and is sent once more; a `fill` never is: the
//! app may have served it already, so a lost fill is `AppClosed`. A
//! stored pairing the app no longer knows (forgotten in Settings) makes the
//! next connection pair again and save the new record.
//!
//! The helper also serves agent fills on the frontmost app's web page
//! (spec `docs/superpowers/specs/2026-12-01-agent-fill-missions-design.md`
//! 5.1), as the extension serves them in a browser: `agent_wait` long-polls
//! for a job, `agent_probe_ok` or `agent_fail` answers a probe,
//! `agent_values` takes the values of the approved item once, and
//! `agent_fill_done` or `agent_fail` ends the fill. Every call of one
//! request goes through the same client: the app binds the request, its
//! fill job and its values to the session that answered the probe. The
//! client remembers, per request, the origin it answered the probe with
//! (never a value), for the values it asks next.
//!
//! Errors (`OnePassError`):
//! - `Locked`: the vault is locked (`status` says `Locked`).
//! - `NotFound`: no such login, or the login has no value for the field.
//! - `AppClosed`: no socket, refused, or the connection was lost.
//! - `Validation { field: "bridge", reason }`: anything else of the bridge.
//!   `reason` is `untrusted_app` (the socket is not held by the OnePass app of
//!   this team), `protocol` (an answer the protocol does not allow), or
//!   the app's own error code (`not_allowed`, `invalid`, `reprompt_required`
//!   and so on, see `onepass_bridge::AppErrorCode`), or `unknown_request`
//!   (an agent request this client holds no job for: nothing was sent).
//! - `Validation { field: "code", reason: "unknown" }`: `agent_fail` with a
//!   code outside its list (nothing was sent).

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use onepass_bridge::BridgeError;
use onepass_bridge::api::{
    CAP_ACCOUNT_HINTS, Ctx, FillField, FillWire, ProbeWire, Request, SecretString, Summary,
};
use onepass_bridge::channel::Channel;
use onepass_bridge::framing::{read_frame, write_frame};
use onepass_bridge::origin::MatchQuality;
use onepass_bridge::pairing::{ExtPairing, PairingRecord};
use onepass_bridge::policy::username_hash;
use onepass_bridge::session;
use onepass_bridge::wire::{self, Envelope};
use onepass_core::autofill_history::BrowserKind;
use onepass_core::fill_plan::context::hash_from_hex;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::error::OnePassError;

/// The helper's opening frame on the socket: protocol version 1, no
/// extension id, no launcher (the socket fixes the helper's extension id).
const OPENING: &[u8] = br#"{"onepass_relay":1}"#;
/// The names the helper pairs under (the app stores its own verified name,
/// "OnePass Fill", next to them).
const EXT_NAME: &str = "OnePass Fill";
const PLATFORM: &str = "macOS";
/// Longest wait for one answer: a fill may wait for Touch ID in the app.
const READ_TIMEOUT: Duration = Duration::from_secs(130);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Version byte of the stored pairing record.
const RECORD_V1: u8 = 1;
/// The codes `agent_fail` sends (`onepass_bridge::api::agent_error`).
const AGENT_FAIL_CODES: [&str; 5] = [
    "tab_mismatch",
    "no_page_url",
    "app_not_allowed",
    "no_fields",
    "timeout",
];
/// The agent requests the client keeps in mind at most, the oldest
/// recorded forgotten first (one at a time in practice: the app sends a
/// fill job only after its probe).
const AGENT_REQUESTS_KEPT: usize = 8;

/// Where the helper keeps its pairing record (its own keychain item).
/// The bytes are opaque: store them as given, return them unchanged.
#[uniffi::export(with_foreign)]
pub trait FillPairingStore: Send + Sync {
    /// The record saved last, if any.
    fn load(&self) -> Option<Vec<u8>>;
    /// Replace the record (after a first pairing or a pairing again).
    fn save(&self, record: Vec<u8>);
}

/// What the app answers to `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFillStatus {
    Locked,
    Unlocked,
    /// The app is not running, or its bridge is off: "Open OnePass".
    AppClosed,
}

/// Where the helper fills: a browser without the extension, or a Mac app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFillClientKind {
    /// Any field outside a browser.
    DesktopApp,
    Safari,
    Chrome,
    Edge,
    Brave,
    Firefox,
    Arc,
    Opera,
    Vivaldi,
    Chromium,
    /// A browser the list above does not name.
    OtherBrowser,
}

impl From<FfiFillClientKind> for BrowserKind {
    fn from(k: FfiFillClientKind) -> Self {
        match k {
            FfiFillClientKind::DesktopApp => Self::DesktopApp,
            FfiFillClientKind::Safari => Self::Safari,
            FfiFillClientKind::Chrome => Self::Chrome,
            FfiFillClientKind::Edge => Self::Edge,
            FfiFillClientKind::Brave => Self::Brave,
            FfiFillClientKind::Firefox => Self::Firefox,
            FfiFillClientKind::Arc => Self::Arc,
            FfiFillClientKind::Opera => Self::Opera,
            FfiFillClientKind::Vivaldi => Self::Vivaldi,
            FfiFillClientKind::Chromium => Self::Chromium,
            FfiFillClientKind::OtherBrowser => Self::Unknown,
        }
    }
}

/// How a candidate matched the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFillMatch {
    /// An app entry of the login (`macapp://<bundle id>`), or the page's
    /// exact host.
    ExactHost,
    /// The page's registrable domain (or an associated domain).
    Domain,
}

/// One login the picker offers, without any secret, in the app's order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFillCandidate {
    /// As the bridge names it: pass it back to `fill` unchanged.
    pub item_id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub title: String,
    /// The login's identifier (not secret).
    pub subtitle: String,
    pub icon_letter: String,
    pub icon_color: String,
    pub has_password: bool,
    pub has_totp: bool,
    /// `None`: a match on the window title (an app) or a search row.
    pub match_quality: Option<FfiFillMatch>,
    /// The account's label when the app offers several accounts.
    pub account: Option<String>,
}

/// What the helper fills.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFillTarget {
    /// A Mac app. `app_name`: its name, for the remembered entry's label
    /// and the key usage log (the app cuts it to 40 characters; the bundle
    /// id stands in when `None`).
    App {
        bundle_id: String,
        app_name: Option<String>,
    },
    /// A page in a browser without the extension (`url` read from the
    /// accessibility tree at the moment of the fill; the list came from
    /// `list_for_url`). The app checks the login against this page as for
    /// the extension (`origin_mismatch` when the page changed) and asks
    /// Touch ID for the page's host. `app_name`: the browser's name, for
    /// the key usage log (the page's host when `None`). Nothing is
    /// remembered: a page needs no app entry.
    Url {
        url: String,
        app_name: Option<String>,
    },
}

/// The field to fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFillField {
    Username,
    Password,
    /// The current one-time code only (never the TOTP secret).
    Totp,
}

/// One value for one fill. The Rust copy is wiped when Swift releases the
/// object. `value()` hands Swift its own copy: Swift copies it into a
/// buffer it overwrites right after the fill, and drops this object at
/// once.
#[derive(uniffi::Object)]
pub struct FfiSecretValue {
    value: Zeroizing<String>,
}

impl std::fmt::Debug for FfiSecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FfiSecretValue(**)")
    }
}

#[uniffi::export]
impl FfiSecretValue {
    /// The value. The returned copy is Swift's to zero.
    pub fn value(&self) -> String {
        self.value.as_str().to_owned()
    }
}

/// A job of the agent loop, from `agent_wait`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiAgentJob {
    /// Find the frontmost app's web page at `url` and answer with
    /// `agent_probe_ok`, or `agent_fail`.
    Probe { request_id: u64, url: String },
    /// The holder approved: fill the probed page (`page_handle`, as given
    /// to `agent_probe_ok`) with `item_id`, a card when `is_card`, and press
    /// its submit button when `submit`. Values by `agent_values`, then
    /// `agent_fill_done`, or `agent_fail`.
    Fill {
        request_id: u64,
        item_id: String,
        is_card: bool,
        submit: bool,
        page_handle: String,
    },
}

/// One value of an agent fill: the field it goes to (`username`,
/// `password`, `totp` for a login; `cardholder`, `number`, `exp_month`,
/// `exp_year`, `cvv` for a card) and the value, in the same wiped wrapper
/// as `fill`.
#[derive(Debug, uniffi::Record)]
pub struct FfiFillValue {
    pub field: String,
    pub value: Arc<FfiSecretValue>,
}

/// Where an agent request stands for this client. Holds the probed
/// origin only, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AgentStep {
    /// A probe job, not answered yet.
    Probing,
    /// Probe answered for `origin`; no fill job yet.
    Probed { origin: String },
    /// A fill job; `origin`: the probed one (`None` when this client did
    /// not answer the probe, after a restart: no values then).
    Filling { origin: Option<String> },
}

/// The agent requests this client holds a job for, by request id. Ids are
/// the app's and restart at 1 with it: the map is emptied with every new
/// session (a ticket is bound to the session that answered the probe), and
/// the oldest entry goes by order of recording, never by id.
#[derive(Debug, Default)]
struct AgentRequests {
    /// By request id: the order it was recorded in, and its step.
    by_id: HashMap<u64, (u64, AgentStep)>,
    next_order: u64,
}

impl AgentRequests {
    fn get(&self, request_id: u64) -> Option<&AgentStep> {
        self.by_id.get(&request_id).map(|(_, step)| step)
    }

    fn remove(&mut self, request_id: u64) -> Option<AgentStep> {
        self.by_id.remove(&request_id).map(|(_, step)| step)
    }

    /// A new session: the requests of the old one are gone with it.
    fn clear(&mut self) {
        self.by_id.clear();
    }

    /// Records `step` for `request_id` as the newest entry, forgetting the
    /// oldest beyond `AGENT_REQUESTS_KEPT`.
    fn put(&mut self, request_id: u64, step: AgentStep) {
        let order = self.next_order;
        self.next_order += 1;
        self.by_id.insert(request_id, (order, step));
        while self.by_id.len() > AGENT_REQUESTS_KEPT {
            let oldest = self
                .by_id
                .iter()
                .min_by_key(|(_, (order, _))| *order)
                .map(|(&id, _)| id);
            match oldest {
                Some(id) => self.by_id.remove(&id),
                None => break,
            };
        }
    }

    /// A probe job: the probes not filled (denied, cancelled, timed out:
    /// the app says nothing of them) are dropped, then it is recorded.
    fn probe_job(&mut self, request_id: u64) {
        self.by_id
            .retain(|_, (_, step)| matches!(step, AgentStep::Filling { .. }));
        self.put(request_id, AgentStep::Probing);
    }

    /// A fill job: it carries the origin the probe was answered with.
    fn fill_job(&mut self, request_id: u64) {
        let origin = match self.get(request_id) {
            Some(AgentStep::Probed { origin }) => Some(origin.clone()),
            _ => None,
        };
        self.put(request_id, AgentStep::Filling { origin });
    }

    /// The probe is being answered for `origin`: `false` when no probe of
    /// that id waits for an answer. Set before the answer goes out, so a
    /// fill job that follows at once finds the origin.
    fn probe_answered(&mut self, request_id: u64, origin: &str) -> bool {
        match self.by_id.get_mut(&request_id) {
            Some((_, step)) if *step == AgentStep::Probing => {
                *step = AgentStep::Probed {
                    origin: origin.to_owned(),
                };
                true
            }
            _ => false,
        }
    }

    /// The answer did not go out: back to waiting, unless a fill job came
    /// meanwhile (never downgraded).
    fn probe_unanswered(&mut self, request_id: u64) {
        if let Some((_, step)) = self.by_id.get_mut(&request_id)
            && matches!(step, AgentStep::Probed { .. })
        {
            *step = AgentStep::Probing;
        }
    }
}

/// A failure inside the client, before it becomes an `OnePassError`.
#[derive(Debug)]
enum Fail {
    /// No socket, refused, or the connection was lost.
    Closed,
    /// The socket is held by someone else than the OnePass app.
    Untrusted,
    /// The app's error code.
    App(String),
    /// An answer the protocol does not allow.
    Protocol,
    /// No answer within the read timeout (or a write that would not go
    /// out): the connection may still be up, the app may still serve the
    /// request. Never retried.
    TimedOut,
}

fn bridge(reason: &str) -> OnePassError {
    OnePassError::Validation {
        field: "bridge".into(),
        reason: reason.into(),
    }
}

impl From<Fail> for OnePassError {
    fn from(f: Fail) -> Self {
        match f {
            Fail::Closed => OnePassError::AppClosed,
            Fail::Untrusted => bridge("untrusted_app"),
            Fail::Protocol => bridge("protocol"),
            Fail::TimedOut => bridge("timeout"),
            Fail::App(code) => match code.as_str() {
                "locked" => OnePassError::Locked,
                "not_found" => OnePassError::NotFound,
                _ => bridge(&code),
            },
        }
    }
}

fn io_fail(e: &io::Error) -> Fail {
    match e.kind() {
        ErrorKind::PermissionDenied => Fail::Untrusted,
        _ => Fail::Closed,
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Whether a request lost with its connection may be sent again: reads
/// only, never a fill (the app may have served it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Retry {
    Once,
    Never,
}

/// Opens a stream to the app, checked, with the opening frame sent.
type Dial = Box<dyn Fn() -> io::Result<UnixStream> + Send + Sync>;

/// What `client_info` says of the place the helper fills in, kept to say
/// it again in every new session.
#[derive(Clone, PartialEq)]
struct ClientInfo {
    browser: BrowserKind,
    profile_id: Option<String>,
    profile_name: Option<String>,
    preferred_vault: Option<String>,
}

/// One open session.
struct Live {
    stream: UnixStream,
    ch: Channel,
    next_id: u64,
    /// Whether the app states `account_hints`, once asked.
    hints: Option<bool>,
    /// The salt of this session's username hashes, once asked.
    salt: Option<Zeroizing<[u8; 32]>>,
    /// The client info this session heard last.
    told: Option<ClientInfo>,
}

impl Live {
    /// One request and its `ok` payload. `Err`: the connection is of no
    /// use any more. `Ok(Err)`: the app's error code.
    fn ask<T: DeserializeOwned>(
        &mut self,
        req: impl FnOnce(u64) -> Request,
    ) -> Result<Result<T, String>, Fail> {
        let id = self.next_id;
        self.next_id += 1;
        let clear = self.call(&req(id))?;
        let reply: Reply<T> = serde_json::from_slice(&clear).map_err(|_| Fail::Protocol)?;
        if reply.id != id {
            return Err(Fail::Protocol);
        }
        match (reply.ok, reply.err) {
            (Some(ok), None) => Ok(Ok(ok)),
            (None, Some(e)) => Ok(Err(e.code)),
            _ => Err(Fail::Protocol),
        }
    }

    /// Whether the app takes the client info and the hashes. An app from
    /// before them refuses the whole request: it never gets one.
    fn hints(&mut self) -> Result<bool, Fail> {
        if let Some(known) = self.hints {
            return Ok(known);
        }
        let known = self
            .ask::<StatusOk>(|id| Request::Status { id })?
            .is_ok_and(|s| s.capabilities.iter().any(|c| c == CAP_ACCOUNT_HINTS));
        self.hints = Some(known);
        Ok(known)
    }

    /// Say `info` to the app, once per session: `Ok(Err)` with its code
    /// when the app refuses it.
    fn tell(&mut self, info: &ClientInfo) -> Result<Result<(), String>, Fail> {
        if self.told.as_ref() == Some(info) || !self.hints()? {
            return Ok(Ok(()));
        }
        let said = self.ask::<AckOk>(|id| Request::ClientInfo {
            id,
            browser: info.browser,
            profile_id: info.profile_id.clone(),
            profile_name: info.profile_name.clone(),
            preferred_vault: info.preferred_vault.clone(),
        })?;
        self.told = Some(info.clone());
        Ok(said.map(|_| ()))
    }

    /// `hash` for an app that takes one.
    fn typed(&mut self, hash: &Option<String>) -> Result<Option<String>, Fail> {
        Ok(match hash {
            Some(h) if self.hints()? => Some(h.clone()),
            _ => None,
        })
    }

    /// Whether the app closed this connection (EOF or an error waiting):
    /// checked before a request is sent, so a fill never goes out on a
    /// connection already gone.
    fn gone(&self) -> bool {
        if self.stream.set_nonblocking(true).is_err() {
            return true;
        }
        let mut b = [0u8; 1];
        // Reading consumes: fine, since any byte here condemns the
        // connection anyway.
        let gone = match io::Read::read(&mut &self.stream, &mut b) {
            // EOF, or a frame nobody asked for (the protocol has none).
            Ok(_) => true,
            Err(e) => e.kind() != ErrorKind::WouldBlock,
        };
        self.stream.set_nonblocking(false).is_err() || gone
    }

    /// Send one request, read its reply's clear text.
    fn call(&mut self, req: &Request) -> Result<Zeroizing<Vec<u8>>, Fail> {
        let body = serde_json::to_vec(req).map_err(|_| Fail::Protocol)?;
        let env = self.ch.seal(&body).map_err(|_| Fail::Protocol)?;
        send(&mut self.stream, &env)?;
        match recv(&mut self.stream)? {
            Envelope::Msg(m) => self.ch.open(&m).map_err(|_| Fail::Protocol),
            Envelope::Error(e) => Err(Fail::App(e.code)),
            _ => Err(Fail::Protocol),
        }
    }
}

/// A transport failure: a timeout, or a lost connection (EOF, reset,
/// broken pipe and the rest).
fn transport(e: &BridgeError) -> Fail {
    match e {
        BridgeError::Io(ErrorKind::TimedOut | ErrorKind::WouldBlock) => Fail::TimedOut,
        _ => Fail::Closed,
    }
}

fn send(s: &mut UnixStream, env: &Envelope) -> Result<(), Fail> {
    write_frame(s, &wire::to_bytes(env)).map_err(|e| transport(&e))
}

fn recv(s: &mut UnixStream) -> Result<Envelope, Fail> {
    match read_frame(s) {
        Ok(Some(f)) => wire::parse(&f).map_err(|_| Fail::Protocol),
        Ok(None) => Err(Fail::Closed),
        Err(e) => Err(transport(&e)),
    }
}

/// Pair on `s` without a code (the app vouches for the helper by its code
/// signature).
fn pair(s: &mut UnixStream) -> Result<PairingRecord, Fail> {
    let (mut p, mut hello) =
        ExtPairing::start(EXT_NAME, PLATFORM, now()).map_err(|_| Fail::Protocol)?;
    hello.auto = true;
    send(s, &Envelope::PairHello(hello))?;
    let offer = match recv(s)? {
        Envelope::PairOffer(o) => o,
        Envelope::Error(e) => return Err(Fail::App(e.code)),
        _ => return Err(Fail::Protocol),
    };
    let (reveal, _) = p.on_offer(offer).map_err(|_| Fail::Protocol)?;
    send(s, &Envelope::PairReveal(reveal))?;
    match recv(s)? {
        Envelope::PairAuto => {}
        Envelope::Error(e) => return Err(Fail::App(e.code)),
        // `PairSas` too: the helper has no screen to compare a code on.
        _ => return Err(Fail::Protocol),
    }
    let done = match recv(s)? {
        Envelope::PairDone(d) => d,
        Envelope::Error(e) => return Err(Fail::App(e.code)),
        _ => return Err(Fail::Protocol),
    };
    p.on_done(done, now()).map_err(|_| Fail::Protocol)?;
    let (confirm, record) = p.confirm(now()).map_err(|_| Fail::Protocol)?;
    send(s, &Envelope::PairConfirm(confirm))?;
    match recv(s)? {
        Envelope::PairOk => Ok(record),
        Envelope::Error(e) => Err(Fail::App(e.code)),
        _ => Err(Fail::Protocol),
    }
}

/// Open a session on `s` with `record`.
fn open_session(mut s: UnixStream, record: &PairingRecord) -> Result<Live, Fail> {
    let (pending, hello) = session::ext_hello(record).map_err(|_| Fail::Protocol)?;
    send(&mut s, &Envelope::Hello(hello))?;
    let welcome = match recv(&mut s)? {
        Envelope::Welcome(w) => w,
        Envelope::Error(e) => return Err(Fail::App(e.code)),
        _ => return Err(Fail::Protocol),
    };
    let (ch, finish) = pending
        .on_welcome(welcome, now())
        .map_err(|_| Fail::Protocol)?;
    send(&mut s, &Envelope::Finish(finish))?;
    Ok(Live {
        stream: s,
        ch,
        next_id: 1,
        hints: None,
        salt: None,
        told: None,
    })
}

/// The stored form: version, pairing id, key, creation time, then the two
/// names, each with a 2-byte length (big endian). `None` when a name does
/// not fit its length (never cut).
fn encode(r: &PairingRecord) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(64 + r.ext_name.len() + r.browser.len()));
    out.push(RECORD_V1);
    out.extend_from_slice(&r.pairing_id);
    out.extend_from_slice(&*r.key);
    out.extend_from_slice(&r.created_at.to_be_bytes());
    for name in [&r.ext_name, &r.browser] {
        let len = u16::try_from(name.len()).ok()?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    Some(out)
}

/// The record of `encode`, or `None` for anything else (then the helper
/// pairs again).
fn decode(b: &[u8]) -> Option<PairingRecord> {
    let (&v, rest) = b.split_first()?;
    if v != RECORD_V1 {
        return None;
    }
    let (id, rest) = rest.split_first_chunk::<16>()?;
    let (key, rest) = rest.split_first_chunk::<32>()?;
    let (at, mut rest) = rest.split_first_chunk::<8>()?;
    let mut names = Vec::with_capacity(2);
    for _ in 0..2 {
        let (len, r) = rest.split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len));
        if r.len() < len {
            return None;
        }
        let (name, r) = r.split_at(len);
        names.push(std::str::from_utf8(name).ok()?.to_owned());
        rest = r;
    }
    if !rest.is_empty() {
        return None;
    }
    let browser = names.pop()?;
    let ext_name = names.pop()?;
    Some(PairingRecord {
        pairing_id: *id,
        key: Zeroizing::new(*key),
        ext_name,
        browser,
        created_at: u64::from_be_bytes(*at),
    })
}

#[derive(Deserialize)]
struct ErrBody {
    code: String,
}

#[derive(Deserialize)]
#[serde(bound = "T: DeserializeOwned")]
struct Reply<T> {
    id: u64,
    #[serde(default)]
    ok: Option<T>,
    #[serde(default)]
    err: Option<ErrBody>,
}

#[derive(Deserialize)]
struct StatusOk {
    locked: bool,
    #[serde(default)]
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct SaltOk {
    salt: SecretString,
}

#[derive(Deserialize)]
struct AckOk {}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AgentKindIn {
    Login,
    Card,
}

/// `onepass_bridge::api::AgentJobWire`, read.
#[derive(Deserialize)]
#[serde(tag = "job", rename_all = "snake_case")]
enum AgentJobIn {
    Probe {
        request_id: u64,
        url: String,
    },
    Fill {
        request_id: u64,
        item_id: String,
        kind: AgentKindIn,
        submit: bool,
        document_id: String,
    },
}

#[derive(Deserialize)]
struct AgentWaitOk {
    job: Option<AgentJobIn>,
}

#[derive(Deserialize)]
struct CardOk {
    cardholder: SecretString,
    number: SecretString,
    exp_month: SecretString,
    exp_year: SecretString,
    #[serde(default)]
    cvv: Option<SecretString>,
}

#[derive(Deserialize)]
struct ItemsOk {
    items: Vec<Summary>,
}

#[derive(Deserialize)]
struct LoginOk {
    #[serde(default)]
    username: Option<SecretString>,
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    totp: Option<SecretString>,
}

fn candidate(s: Summary) -> FfiFillCandidate {
    FfiFillCandidate {
        item_id: s.item_id,
        vault_id: s.vault_id,
        vault_name: s.vault_name,
        title: s.title,
        subtitle: s.subtitle,
        icon_letter: s.icon_letter,
        icon_color: s.icon_color,
        has_password: s.has_password,
        has_totp: s.has_totp,
        match_quality: s.match_quality.map(|m| match m {
            MatchQuality::ExactHost => FfiFillMatch::ExactHost,
            MatchQuality::Domain | MatchQuality::Associated => FfiFillMatch::Domain,
        }),
        account: s.account,
    }
}

/// The non-empty values of `named`, in order, each in its wiped wrapper.
fn fill_values(named: Vec<(&str, Option<SecretString>)>) -> Vec<FfiFillValue> {
    named
        .into_iter()
        .filter_map(|(field, v)| {
            let v = v.filter(|v| !v.expose().is_empty())?;
            Some(FfiFillValue {
                field: field.to_owned(),
                value: Arc::new(FfiSecretValue { value: v.0 }),
            })
        })
        .collect()
}

/// The helper's client of the app's bridge.
#[derive(uniffi::Object)]
pub struct DesktopFillClient {
    dial: Dial,
    store: Arc<dyn FillPairingStore>,
    live: Mutex<Option<Live>>,
    /// What `client_info` was given last.
    info: Mutex<Option<ClientInfo>>,
    /// The agent requests this client holds a job for, by id.
    agent: Mutex<AgentRequests>,
}

impl std::fmt::Debug for DesktopFillClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DesktopFillClient")
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Connect to `path` and send the opening frame; `check` vets the peer.
fn dial(
    path: &PathBuf,
    check: &dyn Fn(&UnixStream) -> io::Result<()>,
    read_timeout: Duration,
) -> io::Result<UnixStream> {
    let mut s = UnixStream::connect(path)?;
    check(&s)?;
    s.set_read_timeout(Some(read_timeout))?;
    s.set_write_timeout(Some(WRITE_TIMEOUT))?;
    write_frame(&mut s, OPENING).map_err(|_| io::Error::from(ErrorKind::BrokenPipe))?;
    Ok(s)
}

#[uniffi::export]
impl DesktopFillClient {
    /// The client of the app listening on `socket_path` (`bridge.sock` in
    /// the App Group container). The helper must be signed by a team with
    /// the identifier `<app>.fill`; the socket must be held by `<app>` of
    /// the same team. Pairs at once when `store` holds no record the app
    /// knows. An app that is not running is no error: `status` then says
    /// `AppClosed`, and the next calls reach the app once it runs.
    #[uniffi::constructor]
    pub fn connect(
        socket_path: String,
        store: Arc<dyn FillPairingStore>,
    ) -> Result<Arc<Self>, OnePassError> {
        #[cfg(target_os = "macos")]
        {
            use onepass_relay::rendezvous::{FILL_SUFFIX, is_app, own_identity, peer_identity};

            let (team, me) = own_identity().ok_or_else(|| bridge("unsigned_helper"))?;
            let app = me
                .strip_suffix(FILL_SUFFIX)
                .filter(|a| !a.is_empty())
                .ok_or_else(|| bridge("unsigned_helper"))?
                .to_owned();
            let path = PathBuf::from(socket_path);
            let check = move |s: &UnixStream| match peer_identity(s) {
                Ok(id) if is_app(&id, &team, &app) => Ok(()),
                _ => Err(io::Error::from(ErrorKind::PermissionDenied)),
            };
            Self::start(Box::new(move || dial(&path, &check, READ_TIMEOUT)), store)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (socket_path, store);
            Err(bridge("macos_only"))
        }
    }

    /// Whether the app runs and its vault is unlocked.
    pub fn status(&self) -> Result<FfiFillStatus, OnePassError> {
        match self.call::<StatusOk>(Retry::Once, |id| Request::Status { id }) {
            Ok(s) if s.locked => Ok(FfiFillStatus::Locked),
            Ok(_) => Ok(FfiFillStatus::Unlocked),
            Err(Fail::Closed) => Ok(FfiFillStatus::AppClosed),
            Err(e) => Err(e.into()),
        }
    }

    /// Ask the app to come forward and unlock (Touch ID or the password,
    /// in the app). Answers at once with the state that follows: `Locked`
    /// until the user unlocked.
    pub fn unlock(&self) -> Result<FfiFillStatus, OnePassError> {
        match self.call::<StatusOk>(Retry::Once, |id| Request::Unlock { id, origin: None }) {
            Ok(s) if s.locked => Ok(FfiFillStatus::Locked),
            Ok(_) => Ok(FfiFillStatus::Unlocked),
            Err(Fail::Closed) => Ok(FfiFillStatus::AppClosed),
            Err(e) => Err(e.into()),
        }
    }

    /// Where the helper fills now: the browser and its profile (an opaque
    /// id and the name shown for it), or `DesktopApp`, and the vault the
    /// user chose for that profile. They order the logins of the lists and
    /// file the choices in the history, nothing else: a vault that is
    /// unknown or not open is ignored.
    ///
    /// Said once: the client says it again in every new session, and to an
    /// app that starts later. Each client has its own: a helper that reads
    /// and fills through two of them says it to both. Nothing goes to an
    /// app that does not know it. `Validation(bridge, invalid)` for an id
    /// or a name the app refuses: the info is then dropped.
    pub fn client_info(
        &self,
        browser: FfiFillClientKind,
        profile_id: Option<String>,
        profile_name: Option<String>,
        preferred_vault: Option<String>,
    ) -> Result<(), OnePassError> {
        let info = ClientInfo {
            browser: browser.into(),
            profile_id,
            profile_name,
            preferred_vault,
        };
        *lock(&self.info) = None;
        match self.on_session(Retry::Once, |l| l.tell(&info)) {
            Ok(()) | Err(Fail::Closed) => {
                *lock(&self.info) = Some(info);
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// The hash of an identifier read on the screen, for the lists below:
    /// 64 hex digits, `SHA-256(salt || lowercase(trim(username)))` with the
    /// salt of the app's session, as the extension's `fill_salt`. It means
    /// nothing in another session, and the salt stays here. The identifier
    /// itself never leaves the helper. `None` for a blank one, or for an
    /// app that takes no hash.
    pub fn username_hash(&self, username: String) -> Result<Option<String>, OnePassError> {
        let username = Zeroizing::new(username);
        if username.trim().is_empty() {
            return Ok(None);
        }
        let hash = self.on_session(Retry::Once, |l| {
            if !l.hints()? {
                return Ok(Ok(None));
            }
            if l.salt.is_none() {
                let ok = match l.ask::<SaltOk>(|id| Request::FillSalt {
                    id,
                    ctx: Ctx::Desktop,
                })? {
                    Ok(ok) => ok,
                    Err(code) => return Ok(Err(code)),
                };
                l.salt = Some(Zeroizing::new(
                    hash_from_hex(ok.salt.expose()).ok_or(Fail::Protocol)?,
                ));
            }
            Ok(Ok(l.salt.as_ref().map(|s| username_hash(s, &username))))
        })?;
        Ok(hash.map(|h| data_encoding::HEXLOWER.encode(&h)))
    }

    /// The logins for the Mac app `bundle_id`: its app entries first, else
    /// logins whose title has a word of `window_title`. With
    /// `typed_username_hash` (`username_hash` of what the identifier field
    /// holds), the login of that identifier comes first.
    #[uniffi::method(default(typed_username_hash = None))]
    pub fn list_for_app(
        &self,
        bundle_id: String,
        window_title: Option<String>,
        typed_username_hash: Option<String>,
    ) -> Result<Vec<FfiFillCandidate>, OnePassError> {
        let ok = self.on_session(Retry::Once, |l| {
            let typed_username_hash = l.typed(&typed_username_hash)?;
            l.ask::<ItemsOk>(|id| Request::ListForApp {
                id,
                ctx: Ctx::Desktop,
                bundle_id: bundle_id.clone(),
                window_title: window_title.clone(),
                typed_username_hash,
            })
        })?;
        Ok(ok.items.into_iter().map(candidate).collect())
    }

    /// The logins for a page shown in a browser without the extension,
    /// `typed_username_hash` as for an app.
    #[uniffi::method(default(typed_username_hash = None))]
    pub fn list_for_url(
        &self,
        url: String,
        typed_username_hash: Option<String>,
    ) -> Result<Vec<FfiFillCandidate>, OnePassError> {
        let ok = self.on_session(Retry::Once, |l| {
            let typed_username_hash = l.typed(&typed_username_hash)?;
            l.ask::<ItemsOk>(|id| Request::ListForOrigin {
                id,
                ctx: Ctx::Desktop,
                origin: url.clone(),
                typed_username_hash,
            })
        })?;
        Ok(ok.items.into_iter().map(candidate).collect())
    }

    /// Free search over the logins (title, username, URLs), for the
    /// picker's search field and its first query (the window title). The
    /// bridge `search` in the desktop context: logins only, no match
    /// quality. A read: sent once more on a lost connection.
    pub fn search(&self, query: String) -> Result<Vec<FfiFillCandidate>, OnePassError> {
        let ok = self.call::<ItemsOk>(Retry::Once, |id| Request::Search {
            id,
            ctx: Ctx::Desktop,
            query: query.clone(),
        })?;
        Ok(ok.items.into_iter().map(candidate).collect())
    }

    /// The value of `field` of the login `item_id` the user picked, and
    /// nothing else. `remember`: add an app entry for the app to the login
    /// first (an `App` target only: a page is matched by its URL, as in the
    /// browser). The app may confirm with Touch ID (`reprompt` items).
    /// `NotFound` when the login has no such value. Never sent twice: a
    /// fill whose connection is lost is `AppClosed`, one with no answer in
    /// time is `Validation(bridge, timeout)`.
    pub fn fill(
        &self,
        target: FfiFillTarget,
        item_id: String,
        field: FfiFillField,
        remember: bool,
    ) -> Result<Arc<FfiSecretValue>, OnePassError> {
        let wire_field = match field {
            FfiFillField::Username => FillField::Username,
            FfiFillField::Password => FillField::Password,
            FfiFillField::Totp => FillField::Totp,
        };
        let mut ok = match target {
            FfiFillTarget::App {
                bundle_id,
                app_name,
            } => self.call::<LoginOk>(Retry::Never, |id| Request::FillForApp {
                id,
                ctx: Ctx::Desktop,
                item_id: item_id.clone(),
                bundle_id: bundle_id.clone(),
                fields: vec![wire_field],
                remember,
                app_name: app_name.clone(),
            })?,
            // The page's own fill, checked by the app like the extension's.
            FfiFillTarget::Url { url, app_name } => {
                self.call::<LoginOk>(Retry::Never, |id| Request::FillLogin {
                    id,
                    ctx: Ctx::Desktop,
                    agent_request: None,
                    item_id: item_id.clone(),
                    origin: url.clone(),
                    fields: vec![wire_field],
                    app_name: app_name.clone(),
                })?
            }
        };
        let value = match field {
            FfiFillField::Username => ok.username.take(),
            FfiFillField::Password => ok.password.take(),
            FfiFillField::Totp => ok.totp.take(),
        };
        let value = value
            .filter(|v| !v.expose().is_empty())
            .ok_or(OnePassError::NotFound)?;
        Ok(Arc::new(FfiSecretValue { value: value.0 }))
    }

    /// The next agent job for the frontmost app's page, waiting up to the
    /// app's long poll (25 s): `None` when none came. Holds this client's
    /// connection while it waits.
    pub fn agent_wait(&self) -> Result<Option<FfiAgentJob>, OnePassError> {
        let ok = self.call::<AgentWaitOk>(Retry::Once, |id| Request::AgentWait { id })?;
        let Some(job) = ok.job else {
            return Ok(None);
        };
        let mut agent = lock(&self.agent);
        let job = match job {
            AgentJobIn::Probe { request_id, url } => {
                agent.probe_job(request_id);
                FfiAgentJob::Probe { request_id, url }
            }
            AgentJobIn::Fill {
                request_id,
                item_id,
                kind,
                submit,
                document_id,
            } => {
                agent.fill_job(request_id);
                FfiAgentJob::Fill {
                    request_id,
                    item_id,
                    is_card: matches!(kind, AgentKindIn::Card),
                    submit,
                    page_handle: document_id,
                }
            }
        };
        Ok(Some(job))
    }

    /// The probe's answer: the page found, by its title, its origin, the
    /// helper's handle to find it again (sent as the wire's document id),
    /// and the frontmost app's name (shown to the holder).
    pub fn agent_probe_ok(
        &self,
        request_id: u64,
        page_title: String,
        origin: String,
        page_handle: String,
        app_name: String,
    ) -> Result<(), OnePassError> {
        if !lock(&self.agent).probe_answered(request_id, &origin) {
            return Err(bridge("unknown_request"));
        }
        let probe = ProbeWire {
            tab_title: page_title,
            origin: origin.clone(),
            document_id: page_handle,
            app_name: Some(app_name),
        };
        let sent = self.call::<AckOk>(Retry::Never, |id| Request::AgentProbeResult {
            id,
            request_id,
            result: Ok(probe.clone()),
        });
        if let Err(e) = sent {
            lock(&self.agent).probe_unanswered(request_id);
            return Err(e.into());
        }
        Ok(())
    }

    /// The probe or the fill of `request_id` failed, for `code`:
    /// `tab_mismatch`, `no_page_url`, `app_not_allowed`, `no_fields` or
    /// `timeout`. Any other code is refused and nothing is sent. Ends the
    /// request for this client.
    pub fn agent_fail(&self, request_id: u64, code: String) -> Result<(), OnePassError> {
        if !AGENT_FAIL_CODES.contains(&code.as_str()) {
            return Err(OnePassError::Validation {
                field: "code".into(),
                reason: "unknown".into(),
            });
        }
        let step = lock(&self.agent).remove(request_id);
        match step {
            Some(AgentStep::Probing) => {
                self.call::<AckOk>(Retry::Never, |id| Request::AgentProbeResult {
                    id,
                    request_id,
                    result: Err(code.clone()),
                })?;
            }
            Some(AgentStep::Filling { .. }) => {
                self.call::<AckOk>(Retry::Never, |id| Request::AgentFillResult {
                    id,
                    request_id,
                    result: Err(code.clone()),
                })?;
            }
            Some(AgentStep::Probed { .. }) | None => return Err(bridge("unknown_request")),
        }
        Ok(())
    }

    /// The values of the approved item for the fill job `request_id`, by
    /// the app's login or card fill in the agent context: given once, for
    /// that item and kind, within the ticket's lifetime (`not_allowed`
    /// otherwise). Empty values are left out. Never sent twice.
    pub fn agent_values(
        &self,
        request_id: u64,
        item_id: String,
        is_card: bool,
    ) -> Result<Vec<FfiFillValue>, OnePassError> {
        let origin = match lock(&self.agent).get(request_id) {
            Some(AgentStep::Filling {
                origin: Some(origin),
            }) => origin.clone(),
            _ => return Err(bridge("unknown_request")),
        };
        if is_card {
            let ok = self.call::<CardOk>(Retry::Never, |id| Request::FillCard {
                id,
                ctx: Ctx::Agent,
                agent_request: Some(request_id),
                item_id: item_id.clone(),
                origin: origin.clone(),
            })?;
            return Ok(fill_values(vec![
                ("cardholder", Some(ok.cardholder)),
                ("number", Some(ok.number)),
                ("exp_month", Some(ok.exp_month)),
                ("exp_year", Some(ok.exp_year)),
                ("cvv", ok.cvv),
            ]));
        }
        // The app leaves the code out unless the ticket allows it.
        let ok = self.call::<LoginOk>(Retry::Never, |id| Request::FillLogin {
            id,
            ctx: Ctx::Agent,
            agent_request: Some(request_id),
            item_id: item_id.clone(),
            origin: origin.clone(),
            fields: vec![FillField::Username, FillField::Password, FillField::Totp],
            app_name: None,
        })?;
        Ok(fill_values(vec![
            ("username", ok.username),
            ("password", ok.password),
            ("totp", ok.totp),
        ]))
    }

    /// The fill job `request_id` is done: the names of the fields filled
    /// (never values), and whether the form was submitted. Ends the
    /// request for this client.
    pub fn agent_fill_done(
        &self,
        request_id: u64,
        filled: Vec<String>,
        submitted: bool,
    ) -> Result<(), OnePassError> {
        match lock(&self.agent).remove(request_id) {
            Some(AgentStep::Filling { .. }) => {}
            _ => return Err(bridge("unknown_request")),
        }
        let fill = FillWire { filled, submitted };
        self.call::<AckOk>(Retry::Never, |id| Request::AgentFillResult {
            id,
            request_id,
            result: Ok(fill.clone()),
        })?;
        Ok(())
    }
}

impl DesktopFillClient {
    /// Test entry: a client of `socket_path` that checks no code signature
    /// (test binaries are signed ad hoc). Never for a shipped helper.
    #[doc(hidden)]
    pub fn connect_for_tests(
        socket_path: String,
        store: Arc<dyn FillPairingStore>,
    ) -> Result<Arc<Self>, OnePassError> {
        Self::connect_for_tests_with_timeout(socket_path, store, READ_TIMEOUT)
    }

    /// `connect_for_tests` with another read timeout.
    #[doc(hidden)]
    pub fn connect_for_tests_with_timeout(
        socket_path: String,
        store: Arc<dyn FillPairingStore>,
        read_timeout: Duration,
    ) -> Result<Arc<Self>, OnePassError> {
        let path = PathBuf::from(socket_path);
        Self::start(
            Box::new(move || dial(&path, &|_| Ok(()), read_timeout)),
            store,
        )
    }

    fn start(dial: Dial, store: Arc<dyn FillPairingStore>) -> Result<Arc<Self>, OnePassError> {
        let client = DesktopFillClient {
            dial,
            store,
            live: Mutex::new(None),
            info: Mutex::new(None),
            agent: Mutex::new(AgentRequests::default()),
        };
        {
            let mut live = lock(&client.live);
            match client.open() {
                Ok(l) => *live = Some(l),
                Err(Fail::Closed) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Arc::new(client))
    }

    /// A new session: with the stored record, else (none, unreadable, or
    /// unknown to the app) after pairing again on a new connection. The
    /// agent requests of the old session go with it: the app bound them to
    /// that session's listener, and may have restarted its ids.
    fn open(&self) -> Result<Live, Fail> {
        lock(&self.agent).clear();
        let stored = self
            .store
            .load()
            .map(Zeroizing::new)
            .and_then(|b| decode(&b));
        if let Some(record) = stored {
            let s = (self.dial)().map_err(|e| io_fail(&e))?;
            match open_session(s, &record) {
                Err(Fail::App(code)) if code == "unknown_pairing" || code == "bad_mac" => {}
                other => return other,
            }
        }
        let mut s = (self.dial)().map_err(|e| io_fail(&e))?;
        let record = pair(&mut s)?;
        // The record's one buffer moves to the store: no second plain copy
        // is made here (the `Zeroizing` wrapper is left empty).
        let mut bytes = encode(&record).ok_or(Fail::Protocol)?;
        self.store.save(std::mem::take(&mut *bytes));
        open_session(s, &record)
    }

    /// One request and its `ok` payload (see `on_session`).
    fn call<T: DeserializeOwned>(
        &self,
        retry: Retry,
        req: impl Fn(u64) -> Request,
    ) -> Result<T, Fail> {
        self.on_session(retry, |l| l.ask(&req))
    }

    /// `work` on the open session, which knows the client info by then.
    /// With `Retry::Once`, a connection found closed is opened again and
    /// `work` done once more.
    fn on_session<T>(
        &self,
        retry: Retry,
        work: impl Fn(&mut Live) -> Result<Result<T, String>, Fail>,
    ) -> Result<T, Fail> {
        let mut live = lock(&self.live);
        let mut retried = retry == Retry::Never;
        loop {
            if live.as_ref().is_none_or(Live::gone) {
                *live = Some(self.open()?);
            }
            let Some(l) = live.as_mut() else {
                return Err(Fail::Closed);
            };
            let info = lock(&self.info).clone();
            // The info only orders lists: refused, the work goes on.
            let told = info.map_or(Ok(()), |i| l.tell(&i).map(|_| ()));
            match told.and_then(|()| work(l)) {
                Ok(Ok(ok)) => return Ok(ok),
                Ok(Err(code)) => return Err(Fail::App(code)),
                Err(Fail::Closed) if !retried => {
                    retried = true;
                    *live = None;
                }
                Err(e) => {
                    *live = None;
                    return Err(e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_round_trips_and_rejects_garbage() {
        let r = PairingRecord {
            pairing_id: [3; 16],
            key: Zeroizing::new([5; 32]),
            ext_name: "OnePass Fill".into(),
            browser: "macOS".into(),
            created_at: 1_700_000_000,
        };
        let b = encode(&r).unwrap();
        let back = decode(&b).unwrap();
        assert_eq!(back.pairing_id, r.pairing_id);
        assert_eq!(*back.key, *r.key);
        assert_eq!(back.ext_name, r.ext_name);
        assert_eq!(back.browser, r.browser);
        assert_eq!(back.created_at, r.created_at);

        assert!(decode(&[]).is_none());
        assert!(decode(&b[..b.len() - 1]).is_none());
        let mut longer = b.to_vec();
        longer.push(0);
        assert!(decode(&longer).is_none());
        let mut v2 = b.to_vec();
        v2[0] = 2;
        assert!(decode(&v2).is_none());
    }

    #[test]
    fn opening_frame_is_the_preamble_of_a_client_with_no_extension() {
        #[cfg(target_os = "macos")]
        assert_eq!(
            OPENING,
            onepass_relay::Preamble::new(None).to_bytes().as_slice()
        );
        assert_eq!(OPENING, br#"{"onepass_relay":1}"#);
    }

    #[test]
    fn app_errors_map_to_the_ffi_error() {
        assert_eq!(
            OnePassError::from(Fail::App("locked".into())),
            OnePassError::Locked
        );
        assert_eq!(
            OnePassError::from(Fail::App("not_found".into())),
            OnePassError::NotFound
        );
        assert_eq!(
            OnePassError::from(Fail::App("not_allowed".into())),
            bridge("not_allowed")
        );
        assert_eq!(OnePassError::from(Fail::Closed), OnePassError::AppClosed);
        assert_eq!(OnePassError::from(Fail::Untrusted), bridge("untrusted_app"));
        assert_eq!(OnePassError::from(Fail::TimedOut), bridge("timeout"));
        assert!(matches!(
            transport(&BridgeError::Io(ErrorKind::WouldBlock)),
            Fail::TimedOut
        ));
        assert!(matches!(
            transport(&BridgeError::Io(ErrorKind::ConnectionReset)),
            Fail::Closed
        ));
    }

    /// The requests an app got, answering `status` as `status` and any
    /// other with an empty list.
    fn fake_app(mut s: UnixStream, status: &'static str) -> Vec<serde_json::Value> {
        let Ok(Some(_)) = read_frame(&mut s) else {
            panic!("no opening frame");
        };
        let Ok(Envelope::Hello(hello)) = recv(&mut s) else {
            panic!("no hello");
        };
        let (pending, welcome) =
            session::host_accept(hello, |_| Some(Zeroizing::new([5; 32]))).unwrap();
        send(&mut s, &Envelope::Welcome(welcome)).unwrap();
        let Ok(Envelope::Finish(finish)) = recv(&mut s) else {
            panic!("no finish");
        };
        let mut ch = pending.on_finish(finish, now()).unwrap();
        let mut got = Vec::new();
        while let Ok(Envelope::Msg(m)) = recv(&mut s) {
            let req: serde_json::Value = serde_json::from_slice(&ch.open(&m).unwrap()).unwrap();
            let ok = match req["op"].as_str() {
                Some("status") => status,
                _ => r#"{"items":[]}"#,
            };
            let reply = format!(r#"{{"id":{},"ok":{ok}}}"#, req["id"]);
            send(&mut s, &ch.seal(reply.as_bytes()).unwrap()).unwrap();
            got.push(req);
        }
        got
    }

    struct Stored(Vec<u8>);

    impl FillPairingStore for Stored {
        fn load(&self) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
        fn save(&self, _: Vec<u8>) {}
    }

    /// What reaches an app whose `status` is `status` when a helper uses
    /// the hints.
    fn heard_with(status: &'static str) -> Vec<serde_json::Value> {
        let record = encode(&PairingRecord {
            pairing_id: [3; 16],
            key: Zeroizing::new([5; 32]),
            ext_name: "OnePass Fill".into(),
            browser: "macOS".into(),
            created_at: 1,
        })
        .unwrap();
        let (mut mine, app) = UnixStream::pair().unwrap();
        let served = std::thread::spawn(move || fake_app(app, status));
        write_frame(&mut mine, OPENING).unwrap();
        let one = Mutex::new(Some(mine));
        let c = DesktopFillClient::start(
            Box::new(move || {
                lock(&one)
                    .take()
                    .ok_or(io::Error::from(ErrorKind::NotFound))
            }),
            Arc::new(Stored(record.to_vec())),
        )
        .unwrap();
        c.client_info(
            FfiFillClientKind::Chrome,
            Some("p1".into()),
            None,
            Some("v1".into()),
        )
        .unwrap();
        let typed = Some("ab".repeat(32));
        c.list_for_app("com.a.b".into(), None, typed.clone())
            .unwrap();
        c.list_for_url("https://a.b".into(), typed).unwrap();
        if status.contains(CAP_ACCOUNT_HINTS) {
            // This app answers a list where a salt is due.
            assert_eq!(c.username_hash("lea".into()), Err(bridge("protocol")));
        } else {
            assert_eq!(c.username_hash("lea".into()), Ok(None));
        }
        drop(c);
        served.join().unwrap()
    }

    #[test]
    fn an_app_without_the_hints_hears_nothing_of_them() {
        let got = heard_with(r#"{"locked":false}"#);
        let ops: Vec<_> = got.iter().map(|r| r["op"].as_str().unwrap()).collect();
        assert_eq!(ops, ["status", "list_for_app", "list_for_origin"]);
        assert!(
            got.iter().all(|r| r.get("typed_username_hash").is_none()),
            "{got:?}"
        );
    }

    #[test]
    fn an_app_with_the_hints_hears_them_once_a_session() {
        let got = heard_with(r#"{"locked":false,"capabilities":["account_hints"]}"#);
        let ops: Vec<_> = got.iter().map(|r| r["op"].as_str().unwrap()).collect();
        assert_eq!(
            ops,
            [
                "status",
                "client_info",
                "list_for_app",
                "list_for_origin",
                "fill_salt"
            ]
        );
        assert_eq!(got[1]["browser"], "chrome");
        assert_eq!(got[1]["preferred_vault"], "v1");
        assert_eq!(got[2]["typed_username_hash"], "ab".repeat(32));
        // The identifier itself went nowhere.
        assert!(!format!("{got:?}").contains("lea"));
    }

    fn probe_answered_for(r: &mut AgentRequests, id: u64) {
        r.probe_job(id);
        assert!(r.probe_answered(id, "https://atlas-cloud.test"));
    }

    #[test]
    fn abandoned_requests_never_shadow_a_lower_id() {
        let mut r = AgentRequests::default();
        // Probes the holder denied, the tool cancelled, or that timed out:
        // the app says nothing of them.
        for id in 100..110 {
            probe_answered_for(&mut r, id);
        }
        r.probe_job(120);
        // An app restart: ids start at 1 again.
        r.clear();
        probe_answered_for(&mut r, 1);
        r.fill_job(1);
        assert_eq!(
            r.get(1),
            Some(&AgentStep::Filling {
                origin: Some("https://atlas-cloud.test".into())
            })
        );
        assert_eq!(r.remove(1).map(|_| ()), Some(()));
        // Without the restart too: a new probe drops the probes left over,
        // and a lower id is never the one evicted.
        for id in 200..220 {
            probe_answered_for(&mut r, id);
        }
        assert_eq!(r.by_id.len(), 1);
        probe_answered_for(&mut r, 2);
        assert_eq!(r.by_id.len(), 1);
        r.fill_job(2);
        assert!(matches!(
            r.get(2),
            Some(AgentStep::Filling { origin: Some(_) })
        ));
    }

    #[test]
    fn fills_left_open_are_evicted_oldest_recorded_first() {
        let mut r = AgentRequests::default();
        for id in (10..20).rev() {
            r.fill_job(id);
        }
        assert_eq!(r.by_id.len(), AGENT_REQUESTS_KEPT);
        // 19 and 18 were recorded first: they went, not 10 and 11.
        assert!(r.get(19).is_none() && r.get(18).is_none());
        assert!(r.get(10).is_some() && r.get(17).is_some());
        r.probe_job(1);
        assert_eq!(r.get(1), Some(&AgentStep::Probing));
    }

    #[test]
    fn a_fill_job_is_never_downgraded_by_a_late_probe_answer() {
        let mut r = AgentRequests::default();
        r.probe_job(7);
        // Answered: the origin is there before the answer goes out, so the
        // fill job that follows at once (on another thread) carries it.
        assert!(r.probe_answered(7, "https://atlas-cloud.test"));
        r.fill_job(7);
        // The answer's send then fails: the fill job stays.
        r.probe_unanswered(7);
        assert_eq!(
            r.get(7),
            Some(&AgentStep::Filling {
                origin: Some("https://atlas-cloud.test".into())
            })
        );
        // Without a fill job, a failed send puts the probe back.
        r.probe_job(8);
        assert!(r.probe_answered(8, "https://atlas-cloud.test"));
        r.probe_unanswered(8);
        assert_eq!(r.get(8), Some(&AgentStep::Probing));
        // A probe answered twice, or never asked: refused.
        assert!(r.probe_answered(8, "https://atlas-cloud.test"));
        assert!(!r.probe_answered(8, "https://atlas-cloud.test"));
        assert!(!r.probe_answered(9, "https://atlas-cloud.test"));
    }

    #[test]
    fn a_name_too_long_for_its_length_is_refused_not_cut() {
        let r = PairingRecord {
            pairing_id: [3; 16],
            key: Zeroizing::new([5; 32]),
            ext_name: "x".repeat(usize::from(u16::MAX) + 1),
            browser: "macOS".into(),
            created_at: 1,
        };
        assert!(encode(&r).is_none());
        let fits = PairingRecord {
            ext_name: "x".repeat(usize::from(u16::MAX)),
            ..r
        };
        assert_eq!(
            decode(&encode(&fits).unwrap()).unwrap().ext_name.len(),
            65535
        );
    }
}
