//! The Mac fill helper's client (spec 2026-11-23-mac-fill-anywhere,
//! `BridgeClient`): `DesktopFillClient` against the production bridge,
//! served over a real Unix socket by an in-process listener that admits
//! every connection as the fill helper (no code signature in tests).
//! Mac only: the socket admission of the fill helper is.
#![cfg(target_os = "macos")]

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use onepass_bridge::framing::{read_frame, write_frame};
use onepass_bridge::wire::{self, Envelope};
use onepass_ffi::*;
use tempfile::TempDir;

const FAST: FfiKdfParams = FfiKdfParams {
    m_kib: 8192,
    t: 1,
    p: 1,
};
const SLACK: &str = "com.tinyspeck.slackmacgap";
const ATLAS: &str = "https://atlas-cloud.test";
const PASSWORD: &str = "Slack-Pass-0042";
const USER: &str = "alex@atlas.dev";

#[derive(Debug, Clone, PartialEq)]
enum Event {
    /// Extension id and verified browser of a stored pairing.
    Stored(String, String),
    Requested,
    /// The first frame of a connection.
    Opening(Vec<u8>),
}

struct Delegate(Mutex<Sender<Event>>);

impl BridgeDelegate for Delegate {
    fn pairing_requested(&self, _request: FfiBridgePairingRequest) {
        let _ = self.0.lock().unwrap().send(Event::Requested);
    }
    fn pairing_ended(&self, _request_id: u64) {}
    fn pairing_stored(&self, p: FfiBridgePairing) {
        let _ = self
            .0
            .lock()
            .unwrap()
            .send(Event::Stored(p.extension_id, p.verified_browser));
    }
    fn pairing_used(&self, _pairing_id: String, _at: u64) {}
    fn unlock_requested(&self, _pairing_id: String, _origin_host: Option<String>) {}
    fn confirm_reprompt(
        &self,
        _slot: String,
        _vault_id: String,
        _item_id: String,
        _pairing_id: String,
        _origin_host: Option<String>,
    ) -> bool {
        false
    }
    fn fill_served(&self, _slot: String, _pairing_id: String, _kind: String) {}
    fn vault_changed(&self, _slot: String, _vault_id: Option<String>) {}
    fn note(&self, _message: String) {}
}

/// The helper's keychain item, in memory.
#[derive(Default)]
struct MemStore {
    record: Mutex<Option<Vec<u8>>>,
    saves: AtomicUsize,
}

impl FillPairingStore for MemStore {
    fn load(&self) -> Option<Vec<u8>> {
        self.record.lock().unwrap().clone()
    }
    fn save(&self, record: Vec<u8>) {
        self.saves.fetch_add(1, Ordering::SeqCst);
        *self.record.lock().unwrap() = Some(record);
    }
}

struct Rig {
    _dir: TempDir,
    server: Arc<BridgeServer>,
    session: Arc<Session>,
    events: Receiver<Event>,
    socket: PathBuf,
}

/// An unlocked account with the Slack login (an app entry for Slack and
/// the Atlas page), the bridge, and a listener on `<dir>/bridge.sock`.
fn rig() -> (Rig, String) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("onepass.db").to_string_lossy().into_owned();
    let created = create_account_with_kdf(db, "Café-étoile".into(), FAST).unwrap();
    let (tx, events) = channel();
    let audit = dir.path().join("bridge-audit.jsonl");
    let server = BridgeServer::new(
        Arc::new(Delegate(Mutex::new(tx.clone()))),
        Vec::new(),
        Vec::new(),
        audit.to_string_lossy().into_owned(),
    );
    server.set_session(Some(created.session.clone()), USER.into());
    let item = slack_login(&created.session);
    let socket = dir.path().join("bridge.sock");
    listen(&server, &socket, tx);
    (
        Rig {
            _dir: dir,
            server,
            session: created.session,
            events,
            socket,
        },
        item,
    )
}

/// Serve every connection to `path` as the socket serves the admitted
/// fill helper, after reading its opening frame.
fn listen(server: &Arc<BridgeServer>, path: &std::path::Path, events: Sender<Event>) {
    let listener = UnixListener::bind(path).unwrap();
    let server = server.clone();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            let (server, events) = (server.clone(), events.clone());
            thread::Builder::new()
                .stack_size(16 << 20)
                .spawn(move || {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let Ok(Some(first)) = read_frame(&mut stream) else {
                        return;
                    };
                    let _ = events.send(Event::Opening(first));
                    stream.set_read_timeout(None).unwrap();
                    serve_fill_for_tests(&server, stream);
                })
                .unwrap();
        }
    });
}

fn slack_login(session: &Arc<Session>) -> String {
    let vault = session.vaults().unwrap()[0].id.clone();
    let mut item = session
        .new_item(vault, FfiItemType::Login, "Slack".into())
        .unwrap();
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        match f.id.as_str() {
            "username" => f.value = FfiFieldValue::Text { value: USER.into() },
            "password" => {
                f.value = FfiFieldValue::Password {
                    value: PASSWORD.into(),
                }
            }
            _ => {}
        }
    }
    item.urls = vec![
        FfiUrl {
            label: "Slack".into(),
            url: format!("macapp://{SLACK}"),
            rule: FfiMatchRule::ExactHost,
            primary: true,
        },
        FfiUrl {
            label: String::new(),
            url: ATLAS.into(),
            rule: FfiMatchRule::Domain,
            primary: false,
        },
    ];
    session.save_item(item).unwrap().id
}

fn client(rig: &Rig, store: &Arc<MemStore>) -> Arc<DesktopFillClient> {
    DesktopFillClient::connect_for_tests(rig.socket.to_string_lossy().into_owned(), store.clone())
        .unwrap()
}

fn drain(events: &Receiver<Event>) -> Vec<Event> {
    thread::sleep(Duration::from_millis(100));
    events.try_iter().collect()
}

fn slack() -> FfiFillTarget {
    FfiFillTarget::App {
        bundle_id: SLACK.into(),
        app_name: Some("Slack".into()),
    }
}

#[test]
fn connects_and_pairs_once() {
    let (rig, _) = rig();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
    let events = drain(&rig.events);
    assert_eq!(
        events[0],
        Event::Opening(br#"{"onepass_relay":1}"#.to_vec()),
        "{events:?}"
    );
    assert!(
        events.contains(&Event::Stored("fill".into(), "OnePass Fill".into())),
        "{events:?}"
    );
    assert!(!events.contains(&Event::Requested), "no pairing sheet");
    drop(c);

    // A second helper run reuses the stored record: no new pairing.
    let c = client(&rig, &store);
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
    let events = drain(&rig.events);
    assert!(
        events.iter().all(|e| matches!(e, Event::Opening(_))),
        "{events:?}"
    );
    assert_eq!(rig.server.pairings().len(), 1);
}

#[test]
fn revoked_pairing_pairs_again_and_saves_the_new_record() {
    let (rig, _) = rig();
    let store = Arc::new(MemStore::default());
    drop(client(&rig, &store));
    let first = store.load().unwrap();
    let id = rig.server.pairings()[0].pairing_id.clone();
    rig.server.forget_pairing(id.clone());

    let c = client(&rig, &store);
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(store.saves.load(Ordering::SeqCst), 2);
    assert_ne!(store.load().unwrap(), first);
    let pairings = rig.server.pairings();
    assert_eq!(pairings.len(), 1);
    assert_ne!(pairings[0].pairing_id, id);
}

#[test]
fn unreadable_record_pairs_again() {
    let (rig, _) = rig();
    let store = Arc::new(MemStore::default());
    *store.record.lock().unwrap() = Some(vec![0xff; 7]);
    let c = client(&rig, &store);
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
}

#[test]
fn lists_slack_for_bundle_id() {
    let (rig, item) = rig();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    let rows = c
        .list_for_app(SLACK.into(), Some("Slack".into()), None)
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].title, "Slack");
    assert_eq!(rows[0].subtitle, USER);
    assert_eq!(rows[0].match_quality, Some(FfiFillMatch::ExactHost));
    assert!(rows[0].has_password);
    assert_eq!(rows[0].item_id.replace('-', ""), item);

    // Another app with no entry and no title word gives nothing.
    let none = c
        .list_for_app("com.example.other".into(), None, None)
        .unwrap();
    assert!(none.is_empty(), "{none:?}");

    // The page of a browser without the extension (same host as the
    // login's Atlas entry).
    let rows = c.list_for_url(ATLAS.into(), None).unwrap();
    assert_eq!(rows[0].title, "Slack", "{rows:?}");
    assert_eq!(rows[0].match_quality, Some(FfiFillMatch::ExactHost));
    let rows = c
        .list_for_url("https://login.atlas-cloud.test".into(), None)
        .unwrap();
    assert_eq!(
        rows[0].match_quality,
        Some(FfiFillMatch::Domain),
        "{rows:?}"
    );
}

#[test]
fn search_finds_logins_by_title_user_and_url() {
    let (rig, item) = rig();
    let vault = rig.session.vaults().unwrap()[0].id.clone();
    // A note titled like the login: the desktop search returns logins only.
    let mut note = rig
        .session
        .new_item(vault, FfiItemType::SecureNote, "Slack notes".into())
        .unwrap();
    for f in note.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "content" {
            f.value = FfiFieldValue::Text {
                value: "Slack workspace notes".into(),
            };
        }
    }
    rig.session.save_item(note).unwrap();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    for query in ["slack", "ALEX@atlas", "atlas-cloud"] {
        let rows = c.search(query.into()).unwrap();
        assert_eq!(rows.len(), 1, "{query}: {rows:?}");
        assert_eq!(rows[0].title, "Slack");
        assert_eq!(rows[0].item_id.replace('-', ""), item);
        assert_eq!(rows[0].match_quality, None);
    }
    assert!(c.search("nothing-like-it".into()).unwrap().is_empty());
}

#[test]
fn fills_password_value() {
    let (rig, _) = rig();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    let row = c.list_for_app(SLACK.into(), None, None).unwrap().remove(0);
    let v = c
        .fill(slack(), row.item_id.clone(), FfiFillField::Password, false)
        .unwrap();
    assert_eq!(v.value(), PASSWORD);
    let v = c
        .fill(slack(), row.item_id.clone(), FfiFillField::Username, false)
        .unwrap();
    assert_eq!(v.value(), USER);
    // No one-time code on this login: nothing to fill.
    assert_eq!(
        c.fill(slack(), row.item_id.clone(), FfiFillField::Totp, false)
            .unwrap_err(),
        OnePassError::NotFound
    );

    // The key usage log names the app.
    let vault = rig.session.vaults().unwrap()[0].id.clone();
    let log = rig
        .session
        .item_key_uses(vault, row.item_id.replace('-', ""))
        .unwrap();
    assert!(!log.is_empty());
    assert!(
        log.iter()
            .all(|u| u.channel == FfiKeyUseChannel::DesktopFill && u.client == "Slack"),
        "{log:?}"
    );
}

#[test]
fn fill_with_remember_adds_the_app_entry() {
    let (rig, _) = rig();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    let row = c.list_for_url(ATLAS.into(), None).unwrap().remove(0);
    let other = FfiFillTarget::App {
        bundle_id: "com.example.atlas".into(),
        app_name: Some("Atlas".into()),
    };
    let v = c
        .fill(other, row.item_id.clone(), FfiFillField::Password, true)
        .unwrap();
    assert_eq!(v.value(), PASSWORD);
    let rows = c
        .list_for_app("com.example.atlas".into(), None, None)
        .unwrap();
    assert_eq!(rows[0].item_id, row.item_id, "{rows:?}");
}

#[test]
fn url_target_fills_on_a_matching_page_only() {
    let (rig, _) = rig();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    let row = c.list_for_url(ATLAS.into(), None).unwrap().remove(0);
    let page = |url: &str| FfiFillTarget::Url {
        url: url.into(),
        app_name: Some("Arc".into()),
    };
    let v = c
        .fill(
            page(ATLAS),
            row.item_id.clone(),
            FfiFillField::Password,
            true,
        )
        .unwrap();
    assert_eq!(v.value(), PASSWORD);
    // Filled as the page's fill, logged under the browser's name; nothing
    // remembered.
    let vault = rig.session.vaults().unwrap()[0].id.clone();
    let log = rig
        .session
        .item_key_uses(vault.clone(), row.item_id.replace('-', ""))
        .unwrap();
    assert_eq!(
        (log[0].channel, log[0].client.as_str()),
        (FfiKeyUseChannel::DesktopFill, "Arc")
    );
    let urls = rig
        .session
        .item(vault, row.item_id.replace('-', ""))
        .unwrap()
        .urls;
    assert_eq!(urls.len(), 2, "{urls:?}");

    // The page changed between the list and the fill: no value.
    assert_eq!(
        c.fill(
            page("https://evil.test"),
            row.item_id.clone(),
            FfiFillField::Password,
            false
        )
        .unwrap_err(),
        OnePassError::Validation {
            field: "bridge".into(),
            reason: "origin_mismatch".into()
        }
    );
    let audit = std::fs::read_to_string(rig._dir.path().join("bridge-audit.jsonl")).unwrap();
    assert!(!audit.contains("evil.test"), "{audit}");
}

#[test]
fn locked_vault_asks_unlock() {
    let (rig, item) = rig();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    rig.session.lock();
    assert_eq!(c.status().unwrap(), FfiFillStatus::Locked);
    assert_eq!(
        c.list_for_app(SLACK.into(), None, None).unwrap_err(),
        OnePassError::Locked
    );
    assert_eq!(
        c.fill(slack(), item, FfiFillField::Password, false)
            .unwrap_err(),
        OnePassError::Locked
    );
}

#[test]
fn app_closed_reports_app_closed() {
    let dir = TempDir::new().unwrap();
    let path = dir
        .path()
        .join("bridge.sock")
        .to_string_lossy()
        .into_owned();
    let store = Arc::new(MemStore::default());
    let c = DesktopFillClient::connect_for_tests(path, store.clone()).unwrap();
    assert_eq!(c.status().unwrap(), FfiFillStatus::AppClosed);
    assert_eq!(
        c.list_for_app(SLACK.into(), None, None).unwrap_err(),
        OnePassError::AppClosed
    );
    assert_eq!(c.unlock().unwrap(), FfiFillStatus::AppClosed);
    assert_eq!(store.saves.load(Ordering::SeqCst), 0);
}

#[test]
fn app_started_later_is_reached() {
    let (rig, _) = rig();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("late.sock");
    let store = Arc::new(MemStore::default());
    let c =
        DesktopFillClient::connect_for_tests(path.to_string_lossy().into_owned(), store.clone())
            .unwrap();
    assert_eq!(c.status().unwrap(), FfiFillStatus::AppClosed);
    let (tx, _rx) = channel();
    listen(&rig.server, &path, tx);
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
}

#[test]
fn blocked_helper_gets_not_allowed() {
    let (rig, _) = rig();
    rig.server.set_blocked_auto(vec!["fill".into()]);
    let store = Arc::new(MemStore::default());
    let err = DesktopFillClient::connect_for_tests(
        rig.socket.to_string_lossy().into_owned(),
        store.clone(),
    )
    .err()
    .unwrap();
    assert_eq!(
        err,
        OnePassError::Validation {
            field: "bridge".into(),
            reason: "not_allowed".into()
        }
    );
    assert_eq!(store.saves.load(Ordering::SeqCst), 0);
}

#[test]
fn unlock_asks_the_app_and_answers_the_state() {
    let (rig, _) = rig();
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    assert_eq!(c.unlock().unwrap(), FfiFillStatus::Unlocked);
    rig.session.lock();
    // The app only comes forward: still locked until the user unlocks.
    assert_eq!(c.unlock().unwrap(), FfiFillStatus::Locked);
    assert_eq!(c.status().unwrap(), FfiFillStatus::Locked);
}

/// The switches of `listen_relay`, each for the app's next reply.
struct Relay {
    /// Swallow it and cut the helper's connection.
    drop: Arc<AtomicBool>,
    /// Swallow it and keep the connection up (the helper waits in vain).
    stall: Arc<AtomicBool>,
}

/// `listen_relay`'s drop switch only.
fn listen_dropping(server: &Arc<BridgeServer>, path: &std::path::Path) -> Arc<AtomicBool> {
    listen_relay(server, path).drop
}

/// A listener that serves the fill helper through a relay of frames, so a
/// test can lose or stall a reply after the app served the request.
fn listen_relay(server: &Arc<BridgeServer>, path: &std::path::Path) -> Relay {
    let relay = Relay {
        drop: Arc::new(AtomicBool::new(false)),
        stall: Arc::new(AtomicBool::new(false)),
    };
    let listener = UnixListener::bind(path).unwrap();
    let (server, flag, stall) = (server.clone(), relay.drop.clone(), relay.stall.clone());
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut helper) = conn else { continue };
            let (server, flag, stall) = (server.clone(), flag.clone(), stall.clone());
            thread::spawn(move || {
                // The opening frame is the socket's, not the host loop's.
                let Ok(Some(_)) = read_frame(&mut helper) else {
                    return;
                };
                let (mut to_app, app) = UnixStream::pair().unwrap();
                thread::Builder::new()
                    .stack_size(16 << 20)
                    .spawn(move || serve_fill_for_tests(&server, app))
                    .unwrap();
                let (mut up_from, mut up_to) =
                    (helper.try_clone().unwrap(), to_app.try_clone().unwrap());
                thread::spawn(move || {
                    while let Ok(Some(f)) = read_frame(&mut up_from) {
                        if write_frame(&mut up_to, &f).is_err() {
                            break;
                        }
                    }
                    let _ = up_to.shutdown(Shutdown::Both);
                });
                while let Ok(Some(f)) = read_frame(&mut to_app) {
                    let reply = matches!(wire::parse(&f), Ok(Envelope::Msg(_)));
                    if reply && flag.swap(false, Ordering::SeqCst) {
                        let _ = helper.shutdown(Shutdown::Both);
                        let _ = to_app.shutdown(Shutdown::Both);
                        return;
                    }
                    if reply && stall.swap(false, Ordering::SeqCst) {
                        continue;
                    }
                    if write_frame(&mut helper, &f).is_err() {
                        break;
                    }
                }
                let _ = helper.shutdown(Shutdown::Both);
            });
        }
    });
    relay
}

/// `fill_for_app` lines of the bridge journal: one per fill served (the
/// key usage log coalesces repeated uses).
fn fills_of(rig: &Rig) -> usize {
    let audit = rig._dir.path().join("bridge-audit.jsonl");
    std::fs::read_to_string(audit)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("\"fill_for_app\""))
        .count()
}

#[test]
fn lost_fill_is_never_sent_twice() {
    let (rig, _) = rig();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("relay.sock");
    let drop_reply = listen_dropping(&rig.server, &path);
    let store = Arc::new(MemStore::default());
    let c =
        DesktopFillClient::connect_for_tests(path.to_string_lossy().into_owned(), store).unwrap();
    let row = c.list_for_app(SLACK.into(), None, None).unwrap().remove(0);

    drop_reply.store(true, Ordering::SeqCst);
    assert_eq!(
        c.fill(slack(), row.item_id.clone(), FfiFillField::Password, false)
            .unwrap_err(),
        OnePassError::AppClosed
    );
    // The app served it once, and only once.
    assert_eq!(fills_of(&rig), 1);
    assert!(!drop_reply.load(Ordering::SeqCst));

    // The next fill opens a new connection: one more, not two.
    let v = c
        .fill(slack(), row.item_id.clone(), FfiFillField::Password, false)
        .unwrap();
    assert_eq!(v.value(), PASSWORD);
    assert_eq!(fills_of(&rig), 2);
}

#[test]
fn lost_read_is_sent_again_once() {
    let (rig, _) = rig();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("relay.sock");
    let drop_reply = listen_dropping(&rig.server, &path);
    let store = Arc::new(MemStore::default());
    let c =
        DesktopFillClient::connect_for_tests(path.to_string_lossy().into_owned(), store).unwrap();
    drop_reply.store(true, Ordering::SeqCst);
    let rows = c.list_for_app(SLACK.into(), None, None).unwrap();
    assert_eq!(rows[0].title, "Slack");
    assert!(!drop_reply.load(Ordering::SeqCst));
}

#[test]
fn stalled_reply_times_out_and_is_never_sent_again() {
    let (rig, _) = rig();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("relay.sock");
    let relay = listen_relay(&rig.server, &path);
    let store = Arc::new(MemStore::default());
    let c = DesktopFillClient::connect_for_tests_with_timeout(
        path.to_string_lossy().into_owned(),
        store,
        Duration::from_millis(800),
    )
    .unwrap();
    let row = c.list_for_app(SLACK.into(), None, None).unwrap().remove(0);
    let timeout = OnePassError::Validation {
        field: "bridge".into(),
        reason: "timeout".into(),
    };

    relay.stall.store(true, Ordering::SeqCst);
    assert_eq!(
        c.fill(slack(), row.item_id.clone(), FfiFillField::Password, false)
            .unwrap_err(),
        timeout
    );
    assert_eq!(fills_of(&rig), 1);

    // A read that times out is not retried either.
    relay.stall.store(true, Ordering::SeqCst);
    assert_eq!(
        c.list_for_app(SLACK.into(), None, None).unwrap_err(),
        timeout
    );
    assert!(!relay.stall.load(Ordering::SeqCst));

    // The next call opens a new connection.
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(fills_of(&rig), 1);
}

// ---- the account hints (spec 2026-12-21-account-environment-and-polish 2, 3)

/// A login of `username` for Slack and the Atlas page, in `vault`.
fn login_of(session: &Arc<Session>, vault: String, title: &str, username: &str) -> String {
    let mut item = session
        .new_item(vault, FfiItemType::Login, title.into())
        .unwrap();
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        match f.id.as_str() {
            "username" => {
                f.value = FfiFieldValue::Text {
                    value: username.into(),
                }
            }
            "password" => {
                f.value = FfiFieldValue::Password {
                    value: PASSWORD.into(),
                }
            }
            _ => {}
        }
    }
    item.urls = [format!("macapp://{SLACK}"), ATLAS.into()]
        .into_iter()
        .map(|url| FfiUrl {
            label: String::new(),
            url,
            rule: FfiMatchRule::ExactHost,
            primary: false,
        })
        .collect();
    session.save_item(item).unwrap().id
}

fn work_vault(session: &Arc<Session>) -> String {
    session
        .create_vault(FfiVaultMeta {
            name: "Work".into(),
            icon: "briefcase".into(),
            color: "blue".into(),
            travel_safe: false,
            mcp_access: false,
        })
        .unwrap()
        .id
}

/// The first title of the app's list and of the page's.
fn firsts(c: &DesktopFillClient, typed: Option<String>) -> [String; 2] {
    let app = c.list_for_app(SLACK.into(), None, typed.clone()).unwrap();
    let page = c.list_for_url(ATLAS.into(), typed).unwrap();
    assert_eq!((app.len(), page.len()), (2, 2), "never fewer nor more");
    [app[0].title.clone(), page[0].title.clone()]
}

#[test]
fn a_typed_username_comes_first_by_its_hash() {
    let (rig, _) = rig();
    let vault = rig.session.vaults().unwrap()[0].id.clone();
    login_of(&rig.session, vault, "Slack client", "lea@client.test");
    let store = Arc::new(MemStore::default());
    let c = client(&rig, &store);
    for (typed, title) in [(USER, "Slack"), (" LEA@client.test ", "Slack client")] {
        let hash = c.username_hash(typed.into()).unwrap().unwrap();
        assert_eq!(hash.len(), 64);
        assert_eq!(firsts(&c, Some(hash)), [title, title], "{typed}");
    }
    assert_eq!(c.username_hash("  ".into()).unwrap(), None);
    // The hash of another session says nothing in this one.
    let other = client(&rig, &store);
    assert_ne!(
        c.username_hash(USER.into()).unwrap(),
        other.username_hash(USER.into()).unwrap()
    );
}

#[test]
fn a_malformed_hash_is_refused() {
    let (rig, _) = rig();
    let c = client(&rig, &Arc::new(MemStore::default()));
    assert_eq!(
        c.list_for_app(SLACK.into(), None, Some("beef".into()))
            .unwrap_err(),
        OnePassError::Validation {
            field: "bridge".into(),
            reason: "invalid".into()
        }
    );
}

#[test]
fn the_preferred_vault_leads_and_outlives_the_connection() {
    let (rig, _) = rig();
    let work = work_vault(&rig.session);
    let personal = rig.session.vaults().unwrap()[0].id.clone();
    login_of(&rig.session, work.clone(), "Slack work", "lea@client.test");
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("relay.sock");
    let drop_reply = listen_dropping(&rig.server, &path);
    let c = DesktopFillClient::connect_for_tests(
        path.to_string_lossy().into_owned(),
        Arc::new(MemStore::default()),
    )
    .unwrap();
    let prefer = |vault: &str| {
        c.client_info(
            FfiFillClientKind::Arc,
            Some("profile-1".into()),
            Some("Work".into()),
            Some(vault.into()),
        )
        .unwrap();
    };
    prefer(&work);
    assert_eq!(firsts(&c, None), ["Slack work", "Slack work"]);
    prefer(&personal);
    assert_eq!(firsts(&c, None), ["Slack", "Slack"]);
    // A new session hears it again.
    prefer(&work);
    drop_reply.store(true, Ordering::SeqCst);
    assert_eq!(firsts(&c, None), ["Slack work", "Slack work"]);
    assert!(!drop_reply.load(Ordering::SeqCst));
    // A vault nobody knows changes nothing and is no error.
    prefer("not-a-vault");
    let plain = client(&rig, &Arc::new(MemStore::default()));
    assert_eq!(firsts(&c, None), firsts(&plain, None));
}

#[test]
fn client_info_waits_for_the_app_and_refuses_a_bad_profile() {
    let (rig, _) = rig();
    let work = work_vault(&rig.session);
    login_of(&rig.session, work.clone(), "Slack work", "lea@client.test");
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("late.sock");
    let c = DesktopFillClient::connect_for_tests(
        path.to_string_lossy().into_owned(),
        Arc::new(MemStore::default()),
    )
    .unwrap();
    // The app is closed: kept, and said once it runs.
    c.client_info(FfiFillClientKind::DesktopApp, None, None, Some(work))
        .unwrap();
    let (tx, _rx) = channel();
    listen(&rig.server, &path, tx);
    assert_eq!(firsts(&c, None), ["Slack work", "Slack work"]);
    assert_eq!(
        c.client_info(
            FfiFillClientKind::Chrome,
            Some("x".repeat(10_000)),
            None,
            None
        )
        .unwrap_err(),
        OnePassError::Validation {
            field: "bridge".into(),
            reason: "invalid".into()
        }
    );
    // The client still works.
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
}

#[test]
fn a_fill_teaches_the_app_the_choice() {
    let (rig, _) = rig();
    let vault = rig.session.vaults().unwrap()[0].id.clone();
    let second = login_of(&rig.session, vault, "Slack zz", "lea@client.test");
    let c = client(&rig, &Arc::new(MemStore::default()));
    c.client_info(
        FfiFillClientKind::DesktopApp,
        Some("apps".into()),
        None,
        None,
    )
    .unwrap();
    assert_eq!(rig.session.autofill_history_count().unwrap(), 0);
    c.fill(slack(), second, FfiFillField::Password, false)
        .unwrap();
    assert_eq!(rig.session.autofill_history_count().unwrap(), 1);
    assert_eq!(firsts(&c, None)[0], "Slack zz");
    // Listed with the sites, and forgotten like one.
    let sites = || rig.session.known_usage_sites(Vec::new()).unwrap();
    assert_eq!(sites(), ["macapp://com.tinyspeck.slackmacgap"]);
    rig.session
        .forget_site_usage(sites().remove(0), Vec::new())
        .unwrap();
    assert!(sites().is_empty());
    assert_eq!(rig.session.autofill_history_count().unwrap(), 0);
}

// ---- the agent loop (spec 2026-12-01-agent-fill-missions 5.1)

use onepass_bridge::agent::{AgentError, AgentHub, AgentKind, FillResult, ListenerKind};

const CARD_NUMBER: &str = "4111 1111 1111 1111";
const LONG: Duration = Duration::from_secs(5);

/// The agent hub is one per process: the agent tests take turns, so that
/// one test's probe never reaches another test's helper.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

fn add_card(session: &Arc<Session>) -> String {
    let vault = session.vaults().unwrap()[0].id.clone();
    let mut card = session
        .new_item(vault, FfiItemType::CreditCard, "Visa".into())
        .unwrap();
    for f in card.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        f.value = match f.id.as_str() {
            "cardholder" => FfiFieldValue::Text {
                value: "Alex Martin".into(),
            },
            "number" => FfiFieldValue::Concealed {
                value: CARD_NUMBER.into(),
            },
            "expiry" => FfiFieldValue::MonthYear {
                year: 2031,
                month: 8,
            },
            _ => continue,
        };
    }
    session.save_item(card).unwrap().id
}

/// The helper's long poll on its own thread, the hub seeing it listen.
fn polling(c: &Arc<DesktopFillClient>, hub: &Arc<AgentHub>) -> thread::JoinHandle<FfiAgentJob> {
    let c = c.clone();
    let poll = thread::spawn(move || c.agent_wait().unwrap().expect("a job"));
    while !hub.has_listener() {
        thread::sleep(Duration::from_millis(10));
    }
    poll
}

type Prober = thread::JoinHandle<Result<(u64, onepass_bridge::agent::ProbeResult), AgentError>>;

/// The tool probes `url` for the frontmost app; the helper takes the job.
fn probe(
    c: &Arc<DesktopFillClient>,
    hub: &Arc<AgentHub>,
    client: &'static str,
    url: &'static str,
) -> (u64, Prober) {
    let poll = polling(c, hub);
    let tool = hub.clone();
    let prober = thread::spawn(move || tool.probe(client, ListenerKind::App, url, LONG));
    match poll.join().unwrap() {
        FfiAgentJob::Probe { request_id, url: u } => {
            assert_eq!(u, url);
            (request_id, prober)
        }
        other => panic!("not a probe: {other:?}"),
    }
}

/// `probe`, answered with the Atlas page of Arc.
fn probed(c: &Arc<DesktopFillClient>, hub: &Arc<AgentHub>, client: &'static str) -> u64 {
    let (rid, prober) = probe(c, hub, client, "https://atlas-cloud.test/login");
    c.agent_probe_ok(
        rid,
        "Atlas Cloud".into(),
        ATLAS.into(),
        "pid-42:win-7:area-9f".into(),
        "Arc".into(),
    )
    .unwrap();
    let (back, page) = prober.join().unwrap().unwrap();
    assert_eq!(back, rid);
    assert_eq!(page.origin, ATLAS);
    rid
}

/// The holder approved: the tool fills `item`, the helper takes the job.
fn approved(
    c: &Arc<DesktopFillClient>,
    hub: &Arc<AgentHub>,
    client: &'static str,
    rid: u64,
    item: &str,
    kind: AgentKind,
) -> thread::JoinHandle<Result<FillResult, AgentError>> {
    let poll = polling(c, hub);
    let tool = hub.clone();
    let item = item.to_owned();
    let filler = thread::spawn(move || {
        tool.fill(
            client,
            rid,
            &item,
            ATLAS,
            kind,
            true,
            false,
            "pid-42:win-7:area-9f",
            LONG,
        )
    });
    match poll.join().unwrap() {
        FfiAgentJob::Fill {
            request_id,
            is_card,
            submit,
            page_handle,
            ..
        } => {
            assert_eq!(request_id, rid);
            assert_eq!(is_card, kind == AgentKind::Card);
            assert!(submit);
            assert_eq!(page_handle, "pid-42:win-7:area-9f");
        }
        other => panic!("not a fill: {other:?}"),
    }
    filler
}

fn values(v: &[FfiFillValue]) -> Vec<(String, String)> {
    v.iter()
        .map(|f| (f.field.clone(), f.value.value()))
        .collect()
}

fn not_allowed() -> OnePassError {
    OnePassError::Validation {
        field: "bridge".into(),
        reason: "not_allowed".into(),
    }
}

#[test]
fn agent_wait_returns_probe_for_app_listener() {
    let _turn = one_at_a_time();
    let (rig, _) = rig();
    let hub = rig.server.agent_hub();
    let c = client(&rig, &Arc::new(MemStore::default()));
    let (rid, prober) = probe(&c, &hub, "wait-probe", "https://atlas-cloud.test/login");
    c.agent_probe_ok(
        rid,
        "Atlas Cloud".into(),
        ATLAS.into(),
        "pid-42:win-7:area-9f".into(),
        "Arc".into(),
    )
    .unwrap();
    let (back, page) = prober.join().unwrap().unwrap();
    assert_eq!(back, rid);
    assert_eq!(page.tab_title, "Atlas Cloud");
    assert_eq!(page.origin, ATLAS);
    // The page handle travels as the wire's document id.
    assert_eq!(page.document_id, "pid-42:win-7:area-9f");
    assert_eq!(page.app_name.as_deref(), Some("Arc"));
    hub.cancel(rid);

    // With no job, the long poll ends empty.
    let started = std::time::Instant::now();
    assert_eq!(c.agent_wait().unwrap(), None);
    assert!(started.elapsed() >= Duration::from_secs(20));
}

#[test]
fn agent_values_refused_without_approved_request() {
    let _turn = one_at_a_time();
    let (rig, item) = rig();
    let hub = rig.server.agent_hub();
    let c = client(&rig, &Arc::new(MemStore::default()));
    let unknown = OnePassError::Validation {
        field: "bridge".into(),
        reason: "unknown_request".into(),
    };
    // A request the helper never saw.
    assert_eq!(
        c.agent_values(9_999, item.clone(), false).unwrap_err(),
        unknown
    );
    // Probed, not approved yet: no fill job, no values.
    let rid = probed(&c, &hub, "values-unapproved");
    assert_eq!(
        c.agent_values(rid, item.clone(), false).unwrap_err(),
        unknown
    );
    hub.cancel(rid);

    // Approved for the login: the app refuses another item, and the login
    // is no card; the ticket still serves the approved login after that.
    let card = add_card(&rig.session);
    let rid = probed(&c, &hub, "values-unapproved");
    let filler = approved(&c, &hub, "values-unapproved", rid, &item, AgentKind::Login);
    assert_eq!(
        c.agent_values(rid, card.clone(), true).unwrap_err(),
        not_allowed()
    );
    assert_eq!(
        c.agent_values(rid, item.clone(), true).unwrap_err(),
        OnePassError::NotFound
    );
    assert_eq!(
        values(&c.agent_values(rid, item.clone(), false).unwrap()),
        [
            ("username".to_owned(), USER.to_owned()),
            ("password".to_owned(), PASSWORD.to_owned())
        ]
    );
    c.agent_fill_done(rid, vec!["username".into(), "password".into()], true)
        .unwrap();
    let out = filler.join().unwrap().unwrap();
    assert_eq!(out.filled, ["username", "password"]);
    assert!(out.submitted);
}

#[test]
fn agent_values_refused_second_time() {
    let _turn = one_at_a_time();
    let (rig, _) = rig();
    let hub = rig.server.agent_hub();
    let card = add_card(&rig.session);
    let c = client(&rig, &Arc::new(MemStore::default()));
    let rid = probed(&c, &hub, "values-twice");
    let filler = approved(&c, &hub, "values-twice", rid, &card, AgentKind::Card);
    assert_eq!(
        values(&c.agent_values(rid, card.clone(), true).unwrap()),
        [
            ("cardholder".to_owned(), "Alex Martin".to_owned()),
            ("number".to_owned(), CARD_NUMBER.to_owned()),
            ("exp_month".to_owned(), "08".to_owned()),
            ("exp_year".to_owned(), "2031".to_owned()),
        ]
    );
    assert_eq!(
        c.agent_values(rid, card.clone(), true).unwrap_err(),
        not_allowed()
    );
    c.agent_fill_done(rid, vec!["number".into()], false)
        .unwrap();
    assert_eq!(filler.join().unwrap().unwrap().filled, ["number"]);
    // The request is over: nothing more for it.
    assert!(c.agent_values(rid, card, true).is_err());
}

#[test]
fn agent_fail_maps_codes() {
    let _turn = one_at_a_time();
    let (rig, item) = rig();
    let hub = rig.server.agent_hub();
    let c = client(&rig, &Arc::new(MemStore::default()));
    for (code, want) in [
        ("tab_mismatch", AgentError::TabMismatch),
        ("no_page_url", AgentError::NoPageUrl),
        ("app_not_allowed", AgentError::AppNotAllowed),
        ("no_fields", AgentError::NoFields),
        ("timeout", AgentError::Timeout),
    ] {
        let (rid, prober) = probe(&c, &hub, "fail-codes", "https://atlas-cloud.test/");
        c.agent_fail(rid, code.into()).unwrap();
        assert_eq!(prober.join().unwrap().unwrap_err(), want, "{code}");
    }

    // An unknown code is refused and sends nothing: the probe still waits
    // for the helper's answer.
    let (rid, prober) = probe(&c, &hub, "fail-codes", "https://atlas-cloud.test/");
    for code in ["denied", "origin_mismatch", "", "TIMEOUT"] {
        assert_eq!(
            c.agent_fail(rid, code.into()).unwrap_err(),
            OnePassError::Validation {
                field: "code".into(),
                reason: "unknown".into(),
            },
            "{code}"
        );
    }
    c.agent_probe_ok(
        rid,
        "Atlas Cloud".into(),
        ATLAS.into(),
        "pid-42:win-7:area-9f".into(),
        "Arc".into(),
    )
    .unwrap();
    assert_eq!(prober.join().unwrap().unwrap().0, rid);

    // A fill job fails the fill.
    let filler = approved(&c, &hub, "fail-codes", rid, &item, AgentKind::Login);
    c.agent_fail(rid, "no_fields".into()).unwrap();
    assert_eq!(filler.join().unwrap().unwrap_err(), AgentError::NoFields);
}

#[test]
fn abandoned_requests_never_block_the_next_one() {
    let _turn = one_at_a_time();
    let (rig, item) = rig();
    let hub = rig.server.agent_hub();
    let c = client(&rig, &Arc::new(MemStore::default()));
    // More than the client keeps: probes the holder refused (the tool
    // cancels), the app saying nothing of them to the helper.
    for _ in 0..10 {
        let rid = probed(&c, &hub, "abandoned");
        hub.cancel(rid);
    }
    let rid = probed(&c, &hub, "abandoned");
    let filler = approved(&c, &hub, "abandoned", rid, &item, AgentKind::Login);
    assert_eq!(c.agent_values(rid, item.clone(), false).unwrap().len(), 2);
    c.agent_fill_done(rid, vec!["username".into(), "password".into()], true)
        .unwrap();
    assert!(filler.join().unwrap().unwrap().submitted);
}
