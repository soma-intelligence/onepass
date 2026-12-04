//! HTTP/1.1 front of a realm.
//!
//! - `POST /v1/guard`: body is a protocol request (`"OPGRQ01" || ...`),
//!   the answer is the signed response (`"OPGRS01" || ...`), 200 whatever
//!   the realm decided (refusals are signed too).
//! - `GET /v1/info`: realm id, response key, limit. Public data.
//! - `GET /healthz`: 200, or 503 once the store is poisoned.
//!
//! Plain `Connection: close` requests of at most [`MAX_BODY`] bytes, a
//! bounded worker pool and read timeouts: the realm is a small, hostile-
//! network service, not a general web server. TLS 1.3 terminates here, in
//! the TEE, because a registration carries a key share.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use data_encoding::HEXLOWER;
use onepass_core::guarded_kit::realm::Realm;
use onepass_core::guarded_kit::wire::{
    RefusalCode, Request, ResponseBody, SignedResponse, decode_request, encode_response,
    request_hash, response_message,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use zeroize::Zeroizing;

use crate::logging;
use crate::store::DurableStore;

pub const MAX_BODY: usize = 8 * 1024;
const MAX_HEAD: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const QUEUE: usize = 256;
/// Registrations per second the whole realm accepts, and the burst.
const REGISTER_RATE: f64 = 20.0;
const REGISTER_BURST: f64 = 100.0;

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self) -> bool {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * REGISTER_RATE).min(REGISTER_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// What every connection shares.
pub struct Shared {
    realm: Mutex<Realm<DurableStore>>,
    response_seed: Zeroizing<[u8; 32]>,
    info: String,
    max_records: usize,
    bucket: Mutex<Bucket>,
}

impl Shared {
    pub fn new(
        realm_id: [u8; 16],
        response_seed: [u8; 32],
        limit: u8,
        max_records: usize,
        store: DurableStore,
    ) -> Result<Shared, String> {
        let realm = Realm::new(response_seed, limit, store);
        let key = realm.response_key().map_err(|e| e.to_string())?;
        let info = json!({
            "realm_id": HEXLOWER.encode(&realm_id),
            "response_key": HEXLOWER.encode(&key),
            "limit": limit,
            "protocol": "OPGRQ01",
            "version": env!("CARGO_PKG_VERSION"),
        })
        .to_string();
        Ok(Shared {
            realm: Mutex::new(realm),
            response_seed: Zeroizing::new(response_seed),
            info,
            max_records,
            bucket: Mutex::new(Bucket {
                tokens: REGISTER_BURST,
                last: Instant::now(),
            }),
        })
    }

    /// Sign a refusal ourselves (quota): same key, same format as the realm.
    fn signed_refusal(&self, request: &[u8], code: RefusalCode) -> Option<Vec<u8>> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&*self.response_seed).ok()?;
        let hash = request_hash(request);
        let body = ResponseBody::Refused(code);
        let sig = pair.sign(&response_message(&hash, &body).ok()?);
        encode_response(&SignedResponse {
            request_hash: hash,
            body,
            sig: sig.as_ref().to_vec(),
        })
        .ok()
    }

    /// The pinned key, for tests and `info`.
    pub fn response_key(&self) -> Option<[u8; 32]> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&*self.response_seed).ok()?;
        pair.public_key().as_ref().try_into().ok()
    }
}

enum Reply {
    Bytes(Vec<u8>),
    Text(&'static str, String),
    Status(u16),
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn guard_call(shared: &Shared, body: &[u8]) -> Reply {
    if let Ok(Request::Register { .. }) = decode_request(body) {
        let full = match shared.realm.lock() {
            Ok(r) => r.store().len() >= shared.max_records,
            Err(_) => return Reply::Status(503),
        };
        let limited = !shared.bucket.lock().map(|mut b| b.take()).unwrap_or(false);
        if full || limited {
            logging::warn(
                "register_refused",
                &[("reason", if full { "full" } else { "rate" }.into())],
            );
            return match shared.signed_refusal(body, RefusalCode::TooLarge) {
                Some(b) => Reply::Bytes(b),
                None => Reply::Status(500),
            };
        }
    }
    let Ok(mut realm) = shared.realm.lock() else {
        return Reply::Status(503);
    };
    if !realm.store().healthy() {
        return Reply::Status(503);
    }
    let out = realm.handle(body, now());
    // A change that is not durable is never answered.
    if !realm.store().healthy() {
        return Reply::Status(503);
    }
    match out {
        Ok(b) => Reply::Bytes(b),
        Err(_) => Reply::Status(500),
    }
}

fn route(shared: &Shared, method: &str, path: &str, body: &[u8]) -> Reply {
    match (method, path) {
        ("POST", "/v1/guard") => guard_call(shared, body),
        ("GET", "/v1/info") => Reply::Text("application/json", shared.info.clone()),
        ("GET", "/healthz") => match shared.realm.lock() {
            Ok(r) if r.store().healthy() => Reply::Text("text/plain", "ok".into()),
            _ => Reply::Status(503),
        },
        (_, "/v1/guard" | "/v1/info" | "/healthz") => Reply::Status(405),
        _ => Reply::Status(404),
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Service Unavailable",
    }
}

fn respond<W: Write>(w: &mut W, code: u16, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status_text(code),
        body.len()
    );
    let _ = w.write_all(head.as_bytes());
    let _ = w.write_all(body);
    let _ = w.flush();
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Serve one request on `s`.
fn serve<S: Read + Write>(s: &mut S, shared: &Shared) {
    let started = Instant::now();
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return respond(s, 431, "text/plain", b"");
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let Ok(head) = std::str::from_utf8(&buf[..head_end]) else {
        return respond(s, 400, "text/plain", b"");
    };
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return respond(s, 400, "text/plain", b"");
    };
    if !version.starts_with("HTTP/1.") {
        return respond(s, 400, "text/plain", b"");
    }
    let mut length: Option<usize> = None;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            return respond(s, 400, "text/plain", b"");
        };
        let k = k.trim().to_ascii_lowercase();
        if k == "transfer-encoding" {
            return respond(s, 501, "text/plain", b"");
        }
        if k == "content-length" {
            match v.trim().parse::<usize>() {
                Ok(n) if length.is_none() => length = Some(n),
                _ => return respond(s, 400, "text/plain", b""),
            }
        }
    }
    let want = match (method, length) {
        ("POST", None) => return respond(s, 411, "text/plain", b""),
        (_, Some(n)) => n,
        (_, None) => 0,
    };
    if want > MAX_BODY {
        return respond(s, 413, "text/plain", b"");
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < want {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(want);
    let reply = route(shared, method, path, &body);
    let (code, ctype, out): (u16, &str, Vec<u8>) = match reply {
        Reply::Bytes(b) => (200, "application/octet-stream", b),
        Reply::Text(t, b) => (200, t, b.into_bytes()),
        Reply::Status(c) => (c, "text/plain", Vec::new()),
    };
    respond(s, code, ctype, &out);
    let kind = match (method, path) {
        ("POST", "/v1/guard") => "guard",
        (_, "/v1/info") => "info",
        (_, "/healthz") => "health",
        _ => "other",
    };
    logging::info(
        "request_handled",
        &[
            ("route", kind.into()),
            ("status", code.into()),
            ("duration_ms", (started.elapsed().as_millis() as u64).into()),
        ],
    );
}

/// TLS 1.3 only, aws-lc-rs, hybrid post-quantum key exchange offered first.
pub fn tls_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
    let mut p = provider::default_provider();
    p.cipher_suites
        .retain(|s| s.version().version == rustls::ProtocolVersion::TLSv1_3);
    p.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("tls cert: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("tls cert: {e}"))?;
    if certs.is_empty() {
        return Err("tls cert: no certificate".into());
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("tls key: {e}"))?;
    let cfg = ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls: {e}"))?;
    Ok(Arc::new(cfg))
}

pub struct Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Server {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop accepting and wait for the workers to finish.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn worker(
    rx: Arc<Mutex<Receiver<TcpStream>>>,
    shared: Arc<Shared>,
    tls: Option<Arc<ServerConfig>>,
) {
    loop {
        let next = match rx.lock() {
            Ok(r) => r.recv(),
            Err(_) => return,
        };
        let Ok(mut tcp) = next else { return };
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
        match &tls {
            None => serve(&mut tcp, &shared),
            Some(cfg) => match ServerConnection::new(cfg.clone()) {
                Ok(conn) => {
                    let mut stream = StreamOwned::new(conn, tcp);
                    serve(&mut stream, &shared);
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
                Err(_) => continue,
            },
        }
    }
}

/// Serve on `listener` with `workers` threads. `tls = None` is plain HTTP,
/// for tests and a loopback hop only.
pub fn start(
    listener: TcpListener,
    shared: Arc<Shared>,
    tls: Option<Arc<ServerConfig>>,
    workers: usize,
) -> std::io::Result<Server> {
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx): (SyncSender<TcpStream>, Receiver<TcpStream>) = sync_channel(QUEUE);
    let rx = Arc::new(Mutex::new(rx));
    let mut threads = Vec::new();
    for _ in 0..workers {
        let (rx, shared, tls) = (rx.clone(), shared.clone(), tls.clone());
        threads.push(std::thread::spawn(move || worker(rx, shared, tls)));
    }
    let flag = stop.clone();
    threads.push(std::thread::spawn(move || {
        for conn in listener.incoming() {
            if flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(c) = conn else { continue };
            // A full queue sheds the connection: bounded memory under flood.
            if tx.try_send(c).is_err() {
                logging::warn("connection_shed", &[]);
            }
        }
        // Dropping the sender ends the workers.
    }));
    Ok(Server {
        addr,
        stop,
        threads,
    })
}
