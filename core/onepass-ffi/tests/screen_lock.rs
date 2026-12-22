//! The locked screen (spec 2026-12-21-account-environment-and-polish 2
//! and 4): the vault stays open behind it, and no client gets a secret nor
//! an approval. Mac only: the socket admission of the fill helper is.
//!
//! The switch is one per process: the tests take turns.
#![cfg(target_os = "macos")]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use onepass_bridge::framing::read_frame;
use onepass_ffi::*;
use serde_json::{Value, json};
use tempfile::TempDir;

const FAST: FfiKdfParams = FfiKdfParams {
    m_kib: 8192,
    t: 1,
    p: 1,
};
const SLACK: &str = "com.tinyspeck.slackmacgap";
const PASSWORD: &str = "Slack-Pass-0042";
const USER: &str = "alex@atlas.dev";

/// One test at a time, from an unlocked screen and back to it.
struct Turn(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Turn {
    fn take() -> Self {
        static TURN: Mutex<()> = Mutex::new(());
        let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        set_screen_locked(false);
        Self(turn)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        set_screen_locked(false);
    }
}

/// The app, which says yes to everything. With `lock_on_ask`, the screen
/// locks while its question is up, and the yes comes after.
#[derive(Default)]
struct Yes {
    lock_on_ask: AtomicBool,
    asked: AtomicUsize,
    pairings: AtomicUsize,
}

impl Yes {
    fn answer(&self) {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.lock_on_ask.load(Ordering::SeqCst) {
            set_screen_locked(true);
        }
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl FfiDeveloperUi for Yes {
    fn approve(&self, _: FfiApprovalRequest) -> FfiAnswer {
        self.answer();
        FfiAnswer {
            decision: FfiDecision::AllowOnce,
            approved_on: Some("phone:7f3a9c".into()),
        }
    }
    fn verify_presence(&self, _: String) -> bool {
        self.answer();
        true
    }
    fn pair_request(&self, _: FfiMcpClient) -> bool {
        self.pairings.fetch_add(1, Ordering::SeqCst);
        true
    }
}

struct Delegate(Arc<Yes>);

impl BridgeDelegate for Delegate {
    fn pairing_requested(&self, _: FfiBridgePairingRequest) {}
    fn pairing_ended(&self, _: u64) {}
    fn pairing_stored(&self, _: FfiBridgePairing) {}
    fn pairing_used(&self, _: String, _: u64) {}
    fn unlock_requested(&self, _: String, _: Option<String>) {}
    fn confirm_reprompt(
        &self,
        _: String,
        _: String,
        _: String,
        _: String,
        _: Option<String>,
    ) -> bool {
        self.0.answer();
        true
    }
    fn fill_served(&self, _: String, _: String, _: String) {}
    fn vault_changed(&self, _: String, _: Option<String>) {}
    fn note(&self, _: String) {}
}

#[derive(Default)]
struct MemStore(Mutex<Option<Vec<u8>>>);

impl FillPairingStore for MemStore {
    fn load(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
    fn save(&self, record: Vec<u8>) {
        *self.0.lock().unwrap() = Some(record);
    }
}

fn account() -> (TempDir, Arc<Session>) {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("onepass.db").to_string_lossy().into_owned();
    let created = create_account_with_kdf(db, "Café-étoile".into(), FAST).unwrap();
    (dir, created.session)
}

fn set(item: &mut FfiItem, id: &str, value: FfiFieldValue) {
    item.sections
        .iter_mut()
        .flat_map(|s| s.fields.iter_mut())
        .find(|f| f.id == id)
        .unwrap()
        .value = value;
}

/// The Slack login, asking for the owner at each use with `reprompt`.
fn slack_login(session: &Arc<Session>, reprompt: bool) -> String {
    let vault = session.vaults().unwrap()[0].id.clone();
    let mut item = session
        .new_item(vault, FfiItemType::Login, "Slack".into())
        .unwrap();
    set(
        &mut item,
        "username",
        FfiFieldValue::Text { value: USER.into() },
    );
    set(
        &mut item,
        "password",
        FfiFieldValue::Password {
            value: PASSWORD.into(),
        },
    );
    item.urls = vec![FfiUrl {
        label: "Slack".into(),
        url: format!("macapp://{SLACK}"),
        rule: FfiMatchRule::ExactHost,
        primary: true,
    }];
    item.reprompt = reprompt;
    session.save_item(item).unwrap().id
}

/// The fill helper against the bridge serving `session`.
fn helper(dir: &TempDir, session: &Arc<Session>, app: &Arc<Yes>) -> Arc<DesktopFillClient> {
    let audit = dir.path().join("bridge-audit.jsonl");
    let server = BridgeServer::new(
        Arc::new(Delegate(app.clone())),
        Vec::new(),
        Vec::new(),
        audit.to_string_lossy().into_owned(),
    );
    server.set_session(Some(session.clone()), USER.into());
    let socket = dir.path().join("bridge.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            let server = server.clone();
            thread::Builder::new()
                .stack_size(16 << 20)
                .spawn(move || {
                    if let Ok(Some(_)) = read_frame(&mut stream) {
                        serve_fill_for_tests(&server, stream);
                    }
                })
                .unwrap();
        }
    });
    DesktopFillClient::connect_for_tests(
        socket.to_string_lossy().into_owned(),
        Arc::new(MemStore::default()),
    )
    .unwrap()
}

fn fill(c: &DesktopFillClient, item: &str) -> Result<Arc<FfiSecretValue>, OnePassError> {
    let target = FfiFillTarget::App {
        bundle_id: SLACK.into(),
        app_name: Some("Slack".into()),
    };
    c.fill(target, item.into(), FfiFillField::Password, false)
}

#[test]
fn the_bridge_answers_locked_and_serves_again_on_the_return() {
    let _turn = Turn::take();
    let (dir, session) = account();
    let item = slack_login(&session, false);
    let c = helper(&dir, &session, &Arc::default());
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(fill(&c, &item).unwrap().value(), PASSWORD);

    set_screen_locked(true);
    assert!(is_screen_locked());
    assert_eq!(c.status().unwrap(), FfiFillStatus::Locked);
    assert_eq!(c.unlock().unwrap(), FfiFillStatus::Locked);
    assert_eq!(
        c.list_for_app(SLACK.into(), None, None).unwrap_err(),
        OnePassError::Locked
    );
    assert_eq!(c.search("slack".into()).unwrap_err(), OnePassError::Locked);
    assert_eq!(fill(&c, &item).err(), Some(OnePassError::Locked));
    // The app itself still reads its session.
    assert_eq!(session.vaults().unwrap().len(), 1);

    set_screen_locked(false);
    assert_eq!(c.status().unwrap(), FfiFillStatus::Unlocked);
    assert_eq!(fill(&c, &item).unwrap().value(), PASSWORD);
}

#[test]
fn a_confirmation_given_after_the_lock_fills_nothing() {
    let _turn = Turn::take();
    let (dir, session) = account();
    let item = slack_login(&session, true);
    let app = Arc::new(Yes::default());
    let c = helper(&dir, &session, &app);
    assert_eq!(fill(&c, &item).unwrap().value(), PASSWORD);
    assert_eq!(app.asked(), 1);

    app.lock_on_ask.store(true, Ordering::SeqCst);
    assert!(fill(&c, &item).is_err());
    assert_eq!(app.asked(), 2);
    // Behind the lock the question is not even put.
    assert_eq!(fill(&c, &item).err(), Some(OnePassError::Locked));
    assert_eq!(app.asked(), 2);
}

// ---- SSH agent

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&u32::try_from(s.len()).unwrap().to_be_bytes());
    out.extend_from_slice(s);
}

fn ssh(sock: &mut UnixStream, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    put_string(&mut frame, body);
    sock.write_all(&frame).unwrap();
    let mut len = [0u8; 4];
    sock.read_exact(&mut len).unwrap();
    let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
    sock.read_exact(&mut reply).unwrap();
    reply
}

const SSH_FAILURE: u8 = 5;
const SSH_SIGN_RESPONSE: u8 = 14;

#[test]
fn the_ssh_agent_offers_no_key_and_signs_nothing() {
    let _turn = Turn::take();
    let (dir, session) = account();
    let key = FfiNewSshKey {
        vault_id: session.vaults().unwrap()[0].id.clone(),
        title: "Github".into(),
        hosts: vec!["github.com".into()],
        use_in_agent: true,
        confirm_each_use: false,
        comment: None,
    };
    session
        .generate_ssh_key(FfiSshKeyType::Ed25519, key)
        .unwrap();
    let public = session.agent_keys().unwrap()[0].public_key.clone();
    let blob = data_encoding::BASE64
        .decode(public.split(' ').nth(1).unwrap().as_bytes())
        .unwrap();
    let mut sign = vec![13u8];
    put_string(&mut sign, &blob);
    put_string(&mut sign, b"session data to sign");
    sign.extend_from_slice(&0u32.to_be_bytes());

    let app = Arc::new(Yes::default());
    let data = dir.path().join("dev");
    let socket = data.join("ssh.sock").display().to_string();
    let host = SshAgentHost::start(
        session.clone(),
        FfiSshAgentConfig {
            data_dir: data.display().to_string(),
            socket_path: socket.clone(),
            allow_forwarded: false,
            known_hosts: Vec::new(),
            require_presence: true,
        },
        app.clone(),
    )
    .unwrap();
    let mut sock = UnixStream::connect(&socket).unwrap();
    assert_eq!(ssh(&mut sock, &sign)[0], SSH_SIGN_RESPONSE);
    assert_eq!(app.asked(), 1);

    // A yes that comes after the lock, on the phone or not, signs nothing.
    app.lock_on_ask.store(true, Ordering::SeqCst);
    assert_eq!(ssh(&mut sock, &sign), [SSH_FAILURE]);
    assert_eq!(app.asked(), 2);
    let ids = ssh(&mut sock, &[11]);
    assert!(
        ids == [SSH_FAILURE] || ids[1..5] == [0, 0, 0, 0],
        "a key is offered: {ids:?}"
    );
    assert_eq!(ssh(&mut sock, &sign), [SSH_FAILURE]);
    assert_eq!(app.asked(), 2, "nothing is asked behind the lock");

    set_screen_locked(false);
    app.lock_on_ask.store(false, Ordering::SeqCst);
    assert_eq!(ssh(&mut sock, &sign)[0], SSH_SIGN_RESPONSE);
    drop(sock);
    host.stop();
}

// ---- MCP server, with the test playing the relay

struct Relay {
    out: UnixStream,
    input: BufReader<UnixStream>,
}

impl Relay {
    fn connect(socket: &str) -> Relay {
        let out = UnixStream::connect(socket).unwrap();
        out.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let input = BufReader::new(out.try_clone().unwrap());
        let mut r = Relay { out, input };
        r.send(&json!({"t": "hello", "v": 1, "client": {
            "id": "team:TEAMID0001:com.exemple.agent", "label": "Agent Exemple",
            "signed": true, "hardened": null,
            "code": {"kind": "team", "team_id": "TEAMID0001", "identifier": "com.exemple.agent"},
            "chain": ["team:TEAMID0001:com.exemple.agent"]}}));
        let init = r.call(
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"}}),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "onepass");
        r
    }

    fn send(&mut self, v: &Value) {
        let mut line = v.to_string();
        line.push('\n');
        self.out.write_all(line.as_bytes()).unwrap();
    }

    /// One request and its reply; a command to run gets the secret back,
    /// as the relay does.
    fn call(&mut self, method: &str, params: Value) -> Value {
        let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        self.send(&json!({"t": "mcp", "line": rpc.to_string()}));
        loop {
            let mut line = String::new();
            self.input.read_line(&mut line).unwrap();
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg["t"] == "exec" {
                self.send(&json!({"t": "exec_result", "id": msg["id"], "ok": {
                    "code": 0, "stdout": "done", "stderr": "",
                    "timed_out": false, "truncated": false}}));
                continue;
            }
            let rpc: Value = serde_json::from_str(msg["line"].as_str().unwrap()).unwrap();
            if rpc.get("id").is_some() {
                return rpc;
            }
        }
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Result<String, String> {
        let r = self.call("tools/call", json!({"name": name, "arguments": arguments}));
        let text = r["result"]["content"][0]["text"].to_string();
        match r["result"]["isError"].as_bool().unwrap() {
            true => Err(text),
            false => Ok(text),
        }
    }
}

#[test]
fn the_mcp_server_refuses_every_tool_and_late_approvals() {
    let _turn = Turn::take();
    let (dir, session) = account();
    let vault = session.vaults().unwrap().remove(0);
    let mut meta = vault.meta.clone();
    meta.mcp_access = true;
    session.update_vault(vault.id.clone(), meta).unwrap();
    let data = dir.path().join("dev");
    let data_dir = data.display().to_string();
    session
        .clone()
        .set_mcp_policy(
            data_dir.clone(),
            vec![FfiClientScopes {
                vault_id: vault.id.clone(),
                scopes: vec!["metadata".into(), "use".into()],
            }],
            true,
        )
        .unwrap();
    let mut note = session
        .new_item(vault.id, FfiItemType::SecureNote, "Jeton Atlas".into())
        .unwrap();
    set(
        &mut note,
        "content",
        FfiFieldValue::Text {
            value: "jeton-secret-atlas-42".into(),
        },
    );
    session.save_item(note).unwrap();
    let run = json!({"command": ["true"],
        "env": {"TOKEN": format!("onepass://{}/Jeton Atlas/content", vault.meta.name)}});

    let app = Arc::new(Yes::default());
    let socket = data.join("mcp.sock").display().to_string();
    let host = McpHost::start_any_relay_for_tests(
        session.clone(),
        FfiMcpHostConfig {
            data_dir: data_dir.clone(),
            socket_path: socket.clone(),
            relay_path: "/unused".into(),
            protected_dirs: vec![dir.path().display().to_string()],
        },
        app.clone(),
    )
    .unwrap();

    // Behind the lock a new client is not even put to the owner.
    set_screen_locked(true);
    let early = Relay::connect(&socket);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(app.pairings.load(Ordering::SeqCst), 0);
    drop(early);
    set_screen_locked(false);

    let mut r = Relay::connect(&socket);
    for _ in 0..200 {
        if !session
            .clone()
            .paired_clients(data_dir.clone())
            .unwrap()
            .is_empty()
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(r.tool("list_vaults", json!({})).is_ok());
    assert!(r.tool("run_with_secrets", run.clone()).is_ok());
    assert_eq!(app.asked(), 1);

    // Approved on the phone once the screen is locked: refused.
    app.lock_on_ask.store(true, Ordering::SeqCst);
    assert!(r.tool("run_with_secrets", run.clone()).is_err());
    assert_eq!(app.asked(), 2);
    for (tool, args) in [
        ("list_vaults", json!({})),
        ("search_items", json!({"query": "Atlas"})),
        ("run_with_secrets", run.clone()),
    ] {
        let refused = r.tool(tool, args).unwrap_err();
        assert!(refused.contains("OnePass is locked"), "{tool}: {refused}");
    }
    // No vault to read: refused by the closed policy, as on a locked one.
    assert!(r.tool("generate_password", json!({})).is_err());
    assert_eq!(app.asked(), 2, "nothing is asked behind the lock");

    set_screen_locked(false);
    app.lock_on_ask.store(false, Ordering::SeqCst);
    assert!(r.tool("run_with_secrets", run).is_ok());
    drop(r);
    host.stop();
}
