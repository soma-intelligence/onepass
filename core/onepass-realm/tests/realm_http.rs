//! The realm server end to end: the core's client against real HTTP
//! servers, journal persistence across restarts, rollback and tamper
//! detection, fail-closed behaviour and HTTP hygiene.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use data_encoding::HEXLOWER;
use onepass_core::crypto::{KdfParams, guard_input, stretch_password};
use onepass_core::guarded_kit::wire::{RefusalCode, ResponseBody, open_response};
use onepass_core::guarded_kit::{
    GuardError, GuardSecret, Locator, RealmInfo, RealmTransport, register, restore,
};
use onepass_realm::anchor::{Anchor, MemoryAnchor};
use onepass_realm::config::{STATE_KEY_INFO, derive32};
use onepass_realm::server::{Server, Shared, start};
use onepass_realm::store::{DurableStore, StoreError};

const LIMIT: u8 = 10;

fn params() -> KdfParams {
    let (m_kib, t, p) = onepass_core::crypto::DEV_KDF_FLOOR;
    KdfParams {
        m_kib,
        t,
        p,
        salt: [3; 32],
    }
}

fn x_of(password: &str) -> [u8; 32] {
    let s = stretch_password(password, &params()).unwrap();
    *guard_input(&s, &params()).unwrap()
}

/// An anchor that can be made to fail.
struct Flaky {
    inner: MemoryAnchor,
    fail: Arc<AtomicBool>,
}

impl Anchor for Flaky {
    fn read(&self) -> std::io::Result<u64> {
        self.inner.read()
    }
    fn advance(&mut self, g: u64) -> std::io::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("anchor down"));
        }
        self.inner.advance(g)
    }
}

struct Node {
    server: Server,
    shared: Arc<Shared>,
    info: RealmInfo,
    anchor: MemoryAnchor,
}

struct Disk {
    dir: PathBuf,
    master: [u8; 32],
    anchor: MemoryAnchor,
    id: [u8; 16],
}

impl Disk {
    fn new(dir: &Path, n: u8) -> Disk {
        Disk {
            dir: dir.join(format!("realm{n}")),
            master: [n; 32],
            anchor: MemoryAnchor::default(),
            id: [n + 100; 16],
        }
    }

    fn state_key(&self) -> [u8; 32] {
        *derive32(&self.master, STATE_KEY_INFO)
    }

    fn open_store(&self, anchor: Box<dyn Anchor>) -> Result<DurableStore, StoreError> {
        DurableStore::open(&self.dir, &self.state_key(), anchor)
    }

    fn boot_with(&self, anchor: Box<dyn Anchor>, max_records: usize) -> Result<Node, StoreError> {
        let store = self.open_store(anchor)?;
        let key = onepass_realm::config::response_key(&self.master);
        let shared = Arc::new(Shared::new(self.id, key, LIMIT, max_records, store).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = start(listener, shared.clone(), None, 4).unwrap();
        let info = RealmInfo {
            id: self.id,
            url: format!("http://{}", server.local_addr()),
            response_key: shared.response_key().unwrap(),
        };
        Ok(Node {
            server,
            shared,
            info,
            anchor: self.anchor.clone(),
        })
    }

    fn boot(&self) -> Node {
        self.boot_with(Box::new(self.anchor.clone()), 100_000)
            .unwrap()
    }

    fn journal(&self) -> PathBuf {
        self.dir.join("journal.bin")
    }
}

fn http(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: realm\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    (code, raw[split + 4..].to_vec())
}

/// The core's client transport over HTTP, one node per realm id.
struct Net {
    addrs: Vec<(RealmInfo, SocketAddr)>,
}

impl Net {
    fn new(nodes: &[&Node]) -> Net {
        Net {
            addrs: nodes
                .iter()
                .map(|n| (n.info.clone(), n.server.local_addr()))
                .collect(),
        }
    }

    fn infos(&self) -> Vec<RealmInfo> {
        self.addrs.iter().map(|(i, _)| i.clone()).collect()
    }
}

impl RealmTransport for Net {
    fn call(&self, realm: &RealmInfo, request: &[u8]) -> Result<Vec<u8>, GuardError> {
        let addr = self
            .addrs
            .iter()
            .find(|(i, _)| i.id == realm.id)
            .map(|(_, a)| *a)
            .ok_or(GuardError::Transport("unknown realm".into()))?;
        let (code, body) = http(addr, "POST", "/v1/guard", request);
        if code != 200 {
            return Err(GuardError::Transport(format!("http {code}")));
        }
        Ok(body)
    }
}

/// Three realm ids that all point at one node (same response key).
fn aliases(node: &Node) -> (Net, Vec<RealmInfo>) {
    let addr = node.server.local_addr();
    let infos: Vec<RealmInfo> = (0..3u8)
        .map(|i| RealmInfo {
            id: [200 + i; 16],
            ..node.info.clone()
        })
        .collect();
    let net = Net {
        addrs: infos.iter().map(|i| (i.clone(), addr)).collect(),
    };
    (net, infos)
}

fn setup(net: &Net, password: &str) -> (GuardSecret, Locator) {
    let g = GuardSecret::generate().unwrap();
    let loc = register(net, &net.infos(), 2, &x_of(password), &g, 1).unwrap();
    (g, loc)
}

struct Cluster {
    _tmp: tempfile::TempDir,
    disks: Vec<Disk>,
}

fn cluster() -> Cluster {
    let tmp = tempfile::tempdir().unwrap();
    let disks = (1..=3).map(|n| Disk::new(tmp.path(), n)).collect();
    Cluster { _tmp: tmp, disks }
}

fn boot_all(c: &Cluster) -> Vec<Node> {
    c.disks.iter().map(|d| d.boot()).collect()
}

fn stop_all(nodes: Vec<Node>) {
    for n in nodes {
        drop(n.shared);
        n.server.stop();
    }
}

#[test]
fn full_flow_over_http() {
    let c = cluster();
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let (g, loc) = setup(&net, "correct horse");
    let back = restore(&net, &net.infos(), &loc, &x_of("correct horse")).unwrap();
    assert_eq!(back.expose(), g.expose());
    match restore(&net, &net.infos(), &loc, &x_of("wrong")) {
        Err(GuardError::WrongPassword { remaining }) => assert!(remaining < LIMIT),
        other => panic!("expected wrong password, got {other:?}"),
    }
    stop_all(nodes);
}

#[test]
fn state_survives_a_restart() {
    let c = cluster();
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let (g, loc) = setup(&net, "pw one");
    stop_all(nodes);
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let back = restore(&net, &net.infos(), &loc, &x_of("pw one")).unwrap();
    assert_eq!(back.expose(), g.expose());
    stop_all(nodes);
}

#[test]
fn attempts_are_counted_across_restarts_and_erasure_is_for_good() {
    let c = cluster();
    let mut nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let (_g, loc) = setup(&net, "right");
    // Nine wrong guesses, a restart between each batch: the counter is on disk.
    for i in 0..9 {
        let net = Net::new(&nodes.iter().collect::<Vec<_>>());
        assert!(matches!(
            restore(&net, &net.infos(), &loc, &x_of("wrong")),
            Err(GuardError::WrongPassword { .. })
        ));
        if i == 4 {
            stop_all(nodes);
            nodes = boot_all(&c);
        }
    }
    // The tenth wrong guess burns the two realms asked first.
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let _ = restore(&net, &net.infos(), &loc, &x_of("wrong"));
    assert!(matches!(
        restore(&net, &net.infos(), &loc, &x_of("right")),
        Err(GuardError::Unavailable { .. })
    ));
    // And a restart does not bring it back.
    stop_all(nodes);
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    assert!(matches!(
        restore(&net, &net.infos(), &loc, &x_of("right")),
        Err(GuardError::Unavailable { .. })
    ));
    stop_all(nodes);
}

#[test]
fn a_rolled_back_disk_is_refused() {
    let c = cluster();
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let (_g, loc) = setup(&net, "pw");
    let old = std::fs::read(c.disks[0].journal()).unwrap();
    for _ in 0..3 {
        let _ = restore(&net, &net.infos(), &loc, &x_of("bad"));
    }
    assert!(nodes[0].anchor.value() > 1);
    stop_all(nodes);
    // An operator restores yesterday's snapshot of the disk.
    std::fs::write(c.disks[0].journal(), old).unwrap();
    match c.disks[0].boot_with(Box::new(c.disks[0].anchor.clone()), 10) {
        Err(StoreError::Rollback { journal, anchor }) => assert!(journal < anchor),
        Err(e) => panic!("expected rollback, got {e}"),
        Ok(_) => panic!("rolled back journal was accepted"),
    }
}

#[test]
fn a_wiped_disk_is_refused() {
    let c = cluster();
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let _ = setup(&net, "pw");
    stop_all(nodes);
    std::fs::remove_file(c.disks[1].journal()).unwrap();
    assert!(matches!(
        c.disks[1].boot_with(Box::new(c.disks[1].anchor.clone()), 10),
        Err(StoreError::Rollback { .. })
    ));
}

#[test]
fn a_tampered_journal_or_wrong_key_is_refused() {
    let c = cluster();
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let _ = setup(&net, "pw");
    stop_all(nodes);
    let path = c.disks[0].journal();
    let good = std::fs::read(&path).unwrap();
    let mut bad = good.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    std::fs::write(&path, bad).unwrap();
    assert!(matches!(
        c.disks[0].open_store(Box::new(c.disks[0].anchor.clone())),
        Err(StoreError::Corrupt(_))
    ));
    std::fs::write(&path, &good).unwrap();
    assert!(matches!(
        DurableStore::open(
            &c.disks[0].dir,
            &[9u8; 32],
            Box::new(c.disks[0].anchor.clone())
        ),
        Err(StoreError::Corrupt(_))
    ));
    assert!(
        c.disks[0]
            .open_store(Box::new(c.disks[0].anchor.clone()))
            .is_ok()
    );
}

#[test]
fn a_torn_last_entry_is_dropped() {
    let c = cluster();
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let (g, loc) = setup(&net, "pw");
    stop_all(nodes);
    let path = c.disks[0].journal();
    let clean = std::fs::read(&path).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    f.write_all(&[0, 0, 1, 0, 7, 7, 7]).unwrap();
    drop(f);
    let nodes = boot_all(&c);
    assert_eq!(std::fs::read(&path).unwrap(), clean);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let back = restore(&net, &net.infos(), &loc, &x_of("pw")).unwrap();
    assert_eq!(back.expose(), g.expose());
    stop_all(nodes);
}

#[test]
fn a_failing_anchor_stops_the_realm_and_answers_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = Disk::new(tmp.path(), 1);
    let fail = Arc::new(AtomicBool::new(false));
    let node = disk
        .boot_with(
            Box::new(Flaky {
                inner: disk.anchor.clone(),
                fail: fail.clone(),
            }),
            100,
        )
        .unwrap();
    let addr = node.server.local_addr();
    assert_eq!(http(addr, "GET", "/healthz", b"").0, 200);
    fail.store(true, Ordering::SeqCst);
    // A registration needs a journal write, which needs the anchor.
    let (net, infos) = aliases(&node);
    let g = GuardSecret::generate().unwrap();
    assert!(register(&net, &infos, 2, &x_of("pw"), &g, 1).is_err());
    assert_eq!(http(addr, "GET", "/healthz", b"").0, 503);
    // The anchor coming back does not un-poison: only a restart does.
    fail.store(false, Ordering::SeqCst);
    assert_eq!(http(addr, "GET", "/healthz", b"").0, 503);
    drop(node.shared);
    node.server.stop();
}

#[test]
fn registrations_stop_at_the_record_quota() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = Disk::new(tmp.path(), 1);
    let node = disk.boot_with(Box::new(disk.anchor.clone()), 4).unwrap();
    let (net, infos) = aliases(&node);
    let g = GuardSecret::generate().unwrap();
    // Three records for the first guard, one more fits, then the quota.
    assert!(register(&net, &infos, 2, &x_of("a"), &g, 1).is_ok());
    // The refusal is signed, so the client sees a clean protocol error.
    assert!(register(&net, &infos, 2, &x_of("b"), &g, 1).is_err());
    drop(node.shared);
    node.server.stop();
}

#[test]
fn http_hygiene() {
    let tmp = tempfile::tempdir().unwrap();
    let disk = Disk::new(tmp.path(), 1);
    let node = disk.boot();
    let addr = node.server.local_addr();

    let (code, body) = http(addr, "GET", "/v1/info", b"");
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v["response_key"],
        HEXLOWER.encode(&node.info.response_key.to_raw())
    );
    assert_eq!(v["realm_id"], HEXLOWER.encode(&disk.id));
    assert_eq!(v["limit"], LIMIT);

    assert_eq!(http(addr, "GET", "/nope", b"").0, 404);
    assert_eq!(http(addr, "GET", "/v1/guard", b"").0, 405);
    assert_eq!(http(addr, "POST", "/v1/guard", &vec![0u8; 9000]).0, 413);

    // Junk gets a signed refusal, not a crash.
    let (code, body) = http(addr, "POST", "/v1/guard", b"junk");
    assert_eq!(code, 200);
    match open_response(&body, b"junk", &node.info.response_key).unwrap() {
        ResponseBody::Refused(RefusalCode::Malformed) => {}
        other => panic!("unexpected {other:?}"),
    }

    // Chunked bodies are not supported, and a bare garbage line is a 400.
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"POST /v1/guard HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    let mut raw = String::new();
    let _ = s.read_to_string(&mut raw);
    assert!(raw.starts_with("HTTP/1.1 501"));
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"garbage\r\n\r\n").unwrap();
    let mut raw = String::new();
    let _ = s.read_to_string(&mut raw);
    assert!(raw.starts_with("HTTP/1.1 400"));

    drop(node.shared);
    node.server.stop();
}

#[test]
fn compaction_keeps_state_and_the_anchor() {
    let c = cluster();
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let (g, loc) = setup(&net, "pw");
    let _ = restore(&net, &net.infos(), &loc, &x_of("bad"));
    stop_all(nodes);
    let mut store = c.disks[0]
        .open_store(Box::new(c.disks[0].anchor.clone()))
        .unwrap();
    let before = store.generation();
    store.compact_now().unwrap();
    assert_eq!(store.generation(), before + 1);
    assert_eq!(c.disks[0].anchor.value(), before + 1);
    drop(store);
    let nodes = boot_all(&c);
    let net = Net::new(&nodes.iter().collect::<Vec<_>>());
    let back = restore(&net, &net.infos(), &loc, &x_of("pw")).unwrap();
    assert_eq!(back.expose(), g.expose());
    stop_all(nodes);
}
