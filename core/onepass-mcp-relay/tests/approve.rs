//! `onepass-mcp approve` against a scripted app on a socket pair, and the
//! binary's exit codes when no app answers.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

use onepass_mcp_relay::approve::{self, Options};
use onepass_mcp_relay::wire::{RelayToApp, VERSION};
use serde_json::{Value, json};

fn options(timeout: Duration) -> Options {
    Options {
        action: "git push origin main".into(),
        details: vec![("Dépôt".into(), "cleon".into())],
        reason: None,
        timeout,
        socket: None,
    }
}

fn hello() -> RelayToApp {
    RelayToApp::Hello {
        v: VERSION,
        client: None,
        error: None,
    }
}

/// The app side: reads the hello and the three MCP lines, checks the
/// call, then sends `replies` (MCP lines) and keeps the socket open.
fn app(stream: UnixStream, replies: Vec<Value>) -> thread::JoinHandle<Value> {
    thread::spawn(move || {
        let mut input = BufReader::new(stream.try_clone().unwrap());
        let mut out = stream;
        let mut read = || {
            let mut line = String::new();
            input.read_line(&mut line).unwrap();
            serde_json::from_str::<Value>(&line).unwrap()
        };
        assert_eq!(read()["t"], "hello");
        let mut call = Value::Null;
        for _ in 0..3 {
            let msg = read();
            let line: Value = serde_json::from_str(msg["line"].as_str().unwrap()).unwrap();
            if line["method"] == "tools/call" {
                call = line;
            }
        }
        for r in replies {
            let msg = json!({"t": "mcp", "line": r.to_string()});
            out.write_all(format!("{msg}\n").as_bytes()).unwrap();
        }
        thread::sleep(Duration::from_millis(800));
        call
    })
}

fn result(text: &str, error: bool) -> Value {
    json!({"jsonrpc": "2.0", "id": 2, "result": {"isError": error,
        "content": [{"type": "text", "text": text}]}})
}

#[test]
fn an_approval_exits_zero_and_shows_the_code() {
    let (mine, theirs) = UnixStream::pair().unwrap();
    let progress = json!({"jsonrpc": "2.0", "method": "notifications/progress",
        "params": {"progressToken": "approve", "progress": 0,
            "message": "Approve on your Mac or iPhone. Code: kqmt"}});
    let server = app(
        theirs,
        vec![
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
            progress,
            result(r#"{"approved":true,"approved_on":"mac"}"#, false),
        ],
    );
    let mut codes = Vec::new();
    let exit = approve::run_on(mine, &hello(), &options(Duration::from_secs(5)), &mut |c| {
        codes.push(c.to_owned())
    });
    assert_eq!(exit, approve::EXIT_APPROVED);
    assert_eq!(codes, ["kqmt"]);
    let call = server.join().unwrap();
    assert_eq!(call["params"]["name"], "request_approval");
    assert_eq!(
        call["params"]["arguments"]["action"],
        "git push origin main"
    );
    assert_eq!(call["params"]["arguments"]["details"][0]["label"], "Dépôt");
    assert_eq!(call["params"]["_meta"]["progressToken"], "approve");
}

#[test]
fn a_refusal_a_lease_and_silence_have_their_own_codes() {
    for (reply, want) in [
        (result("denied by the user", true), approve::EXIT_DENIED),
        (
            result("strong authentication failed", true),
            approve::EXIT_DENIED,
        ),
        (
            result("lease expired: approve the renewal", true),
            approve::EXIT_REFUSED,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32000,
                "message": "OnePass is locked on this Mac. Approve on your iPhone or unlock the app."}}),
            approve::EXIT_UNAVAILABLE,
        ),
    ] {
        let (mine, theirs) = UnixStream::pair().unwrap();
        let server = app(theirs, vec![reply]);
        let exit = approve::run_on(
            mine,
            &hello(),
            &options(Duration::from_secs(5)),
            &mut |_| {},
        );
        assert_eq!(exit, want);
        server.join().unwrap();
    }
    // Nobody answers in time.
    let (mine, theirs) = UnixStream::pair().unwrap();
    let server = app(theirs, vec![]);
    let exit = approve::run_on(
        mine,
        &hello(),
        &options(Duration::from_millis(300)),
        &mut |_| {},
    );
    assert_eq!(exit, approve::EXIT_TIMEOUT);
    server.join().unwrap();
    // The app goes away.
    let (mine, theirs) = UnixStream::pair().unwrap();
    drop(theirs);
    let exit = approve::run_on(
        mine,
        &hello(),
        &options(Duration::from_secs(5)),
        &mut |_| {},
    );
    assert_eq!(exit, approve::EXIT_UNAVAILABLE);
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_onepass-mcp"))
}

#[test]
fn the_binary_says_usage_and_unreachable_by_exit_code() {
    let out = bin().args(["approve"]).output().unwrap();
    assert_eq!(out.status.code(), Some(64));
    let dir = tempfile::tempdir().unwrap();
    let missing: PathBuf = dir.path().join("none.sock");
    let out = bin()
        .args(["approve", "--action", "git push", "--socket"])
        .arg(&missing)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(69));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not reachable"));
}
