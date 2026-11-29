//! `onepass-mcp approve`: asks the owner to approve an action outside the
//! vault (agent action approval spec 2026-11-29, section 5) and answers by
//! its exit code, for hooks (`git pre-push`, Claude Code `PreToolUse`).
//!
//! It opens one MCP session to the app over its socket, as the relay does
//! (same hello, so the app sees the same client: the first ancestor that is
//! not a launcher), calls `request_approval` and waits for the answer. The
//! confirmation code goes to stderr. Nothing is read from the vault and no
//! secret is ever on the command line.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::wire::{AppToRelay, Line, LineReader, MAX_WIRE_LINE, RelayToApp, decode, encode};

/// Approved.
pub const EXIT_APPROVED: u8 = 0;
/// Refused by the owner (or by Touch ID / Face ID).
pub const EXIT_DENIED: u8 = 1;
/// No answer within the timeout.
pub const EXIT_TIMEOUT: u8 = 2;
/// The app refused to ask: client not paired, lease ended, rate limit,
/// audit log unusable.
pub const EXIT_REFUSED: u8 = 3;
/// `EX_USAGE` of sysexits.h.
pub const EXIT_USAGE: u8 = 64;
/// `EX_UNAVAILABLE` of sysexits.h: no app on the socket, or locked.
pub const EXIT_UNAVAILABLE: u8 = 69;

pub const USAGE: &str = "usage: onepass-mcp approve --action <text> [--detail <label>=<value>]... [--reason <text>] [--wait] [--timeout <seconds>] [--socket <path>]";

/// Default wait, in seconds.
pub const DEFAULT_TIMEOUT: u64 = 120;
const MIN_TIMEOUT: u64 = 10;
const MAX_TIMEOUT: u64 = 600;
const MAX_DETAILS: usize = 12;

/// Parsed arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub action: String,
    pub details: Vec<(String, String)>,
    pub reason: Option<String>,
    pub timeout: Duration,
    /// `None`: the default socket of the installed app.
    pub socket: Option<PathBuf>,
}

/// Parses the arguments after `approve`. Errors are usage messages.
pub fn parse(args: &[OsString]) -> Result<Options, String> {
    let mut action = None;
    let mut details = Vec::new();
    let mut reason = None;
    let mut timeout = DEFAULT_TIMEOUT;
    let mut socket = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let arg = arg.to_str().ok_or("arguments must be UTF-8")?;
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
            _ => (arg, None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            match &inline {
                Some(v) => Ok(v.clone()),
                None => it
                    .next()
                    .and_then(|v| v.to_str())
                    .map(str::to_owned)
                    .ok_or(format!("{name} needs a value")),
            }
        };
        match flag {
            "--action" => action = Some(value("--action")?),
            "--detail" => {
                let d = value("--detail")?;
                let (l, v) = d.split_once('=').ok_or("--detail takes <label>=<value>")?;
                if l.is_empty() {
                    return Err("--detail needs a label".into());
                }
                details.push((l.to_owned(), v.to_owned()));
            }
            "--reason" => reason = Some(value("--reason")?),
            "--timeout" => {
                timeout = value("--timeout")?
                    .parse()
                    .map_err(|_| "--timeout takes a number of seconds")?;
                if !(MIN_TIMEOUT..=MAX_TIMEOUT).contains(&timeout) {
                    return Err(format!(
                        "--timeout must be {MIN_TIMEOUT} to {MAX_TIMEOUT} seconds"
                    ));
                }
            }
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            // Waiting is what the command does; the flag says so in scripts.
            "--wait" if inline.is_none() => {}
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    let action = action
        .filter(|a| !a.trim().is_empty())
        .ok_or("--action is required")?;
    if action.chars().count() > 200 {
        return Err("--action is at most 200 characters".into());
    }
    if details.len() > MAX_DETAILS {
        return Err(format!("at most {MAX_DETAILS} --detail"));
    }
    Ok(Options {
        action,
        details,
        reason,
        timeout: Duration::from_secs(timeout),
        socket,
    })
}

/// The `tools/call` arguments of `request_approval`.
pub fn arguments(o: &Options) -> Value {
    let mut args = json!({"action": o.action});
    if !o.details.is_empty() {
        args["details"] = o
            .details
            .iter()
            .map(|(l, v)| json!({"label": l, "value": v}))
            .collect();
    }
    if let Some(r) = &o.reason {
        args["reason"] = json!(r);
    }
    args
}

/// The exit code for the result of the `tools/call`.
pub fn exit_of(reply: &Value) -> u8 {
    if let Some(result) = reply.get("result") {
        if result.get("isError") == Some(&Value::Bool(true)) {
            let text = result["content"][0]["text"].as_str().unwrap_or("");
            return if text.starts_with("denied by the user") || text.contains("authentication") {
                EXIT_DENIED
            } else {
                EXIT_REFUSED
            };
        }
        let text = result["content"][0]["text"].as_str().unwrap_or("");
        let approved = serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| v.get("approved").and_then(Value::as_bool))
            .or_else(|| result["structuredContent"]["approved"].as_bool());
        return if approved == Some(true) {
            EXIT_APPROVED
        } else {
            EXIT_REFUSED
        };
    }
    // A JSON-RPC error: the gate's "locked" answer, or a bad request.
    let message = reply["error"]["message"].as_str().unwrap_or("");
    if message.contains("locked") {
        EXIT_UNAVAILABLE
    } else {
        EXIT_REFUSED
    }
}

/// The code in a pending-approval notification, if any.
pub fn code_in(notification: &Value) -> Option<String> {
    let p = &notification["params"];
    let text = p["message"].as_str().or_else(|| p["data"].as_str())?;
    let code = text.split("Code: ").nth(1)?.trim();
    (!code.is_empty() && code.len() <= 16 && code.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| code.to_owned())
}

/// Runs the approval over `stream` (connected to the app), the hello
/// already computed. `notice` gets the code once the owner is asked.
#[cfg(unix)]
pub fn run_on(
    stream: std::os::unix::net::UnixStream,
    hello: &RelayToApp,
    o: &Options,
    notice: &mut dyn FnMut(&str),
) -> u8 {
    let deadline = Instant::now() + o.timeout;
    let Ok(read_half) = stream.try_clone() else {
        return EXIT_UNAVAILABLE;
    };
    let mut out = stream;
    let mut send =
        |msg: &RelayToApp| -> bool { encode(msg).is_ok_and(|line| out.write_all(&line).is_ok()) };
    let mcp = |v: Value| RelayToApp::Mcp {
        line: zeroize::Zeroizing::new(v.to_string()),
    };
    if !send(hello)
        || !send(&mcp(
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "onepass-approve", "version": env!("CARGO_PKG_VERSION")}}}),
        ))
        || !send(&mcp(
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        ))
        || !send(&mcp(
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "request_approval", "arguments": arguments(o),
            "_meta": {"progressToken": "approve"}}}),
        ))
    {
        return EXIT_UNAVAILABLE;
    }
    let mut lines = LineReader::new(read_half, MAX_WIRE_LINE);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || lines.get_ref().set_read_timeout(Some(left)).is_err() {
            return EXIT_TIMEOUT;
        }
        let line = match lines.next_line() {
            Ok(Some(Line::Complete(l))) => l,
            Ok(_) => return EXIT_UNAVAILABLE,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return EXIT_TIMEOUT;
            }
            Err(_) => return EXIT_UNAVAILABLE,
        };
        let Ok(AppToRelay::Mcp { line }) = decode::<AppToRelay>(&line) else {
            // No command or file is asked for this tool: anything else ends.
            return EXIT_UNAVAILABLE;
        };
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            return EXIT_UNAVAILABLE;
        };
        if v.get("id").is_none() {
            if let Some(code) = code_in(&v) {
                notice(&code);
            }
            continue;
        }
        if v["id"] == 2 {
            return exit_of(&v);
        }
        if v["id"] == 1 && v.get("error").is_some() {
            return exit_of(&v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn arguments_parse() {
        let o = parse(&os(&[
            "--action",
            "git push origin main",
            "--detail",
            "Dépôt=cleon",
            "--detail=Commits=3",
            "--reason",
            "release",
            "--wait",
            "--timeout",
            "30",
            "--socket=/tmp/s",
        ]))
        .unwrap();
        assert_eq!(o.action, "git push origin main");
        assert_eq!(
            o.details,
            [
                ("Dépôt".into(), "cleon".into()),
                ("Commits".into(), "3".into())
            ]
        );
        assert_eq!(o.timeout, Duration::from_secs(30));
        assert_eq!(o.socket, Some(PathBuf::from("/tmp/s")));
        let a = arguments(&o);
        assert_eq!(a["details"][1]["value"], "3");
        assert_eq!(a["reason"], "release");
        for bad in [
            vec![],
            vec!["--action", ""],
            vec!["--action", "x", "--timeout", "5"],
            vec!["--action", "x", "--detail", "novalue"],
            vec!["--action", "x", "--bogus"],
            vec!["--action"],
        ] {
            assert!(parse(&os(&bad)).is_err(), "{bad:?}");
        }
        let many: Vec<String> = (0..13)
            .flat_map(|i| ["--detail".into(), format!("l{i}=v")])
            .collect();
        let mut args = vec!["--action".to_owned(), "x".to_owned()];
        args.extend(many);
        let args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
        assert!(parse(&args).is_err());
    }

    #[test]
    fn results_map_to_exit_codes() {
        let ok = json!({"result": {"isError": false,
            "content": [{"type": "text", "text": "{\"approved\":true,\"approved_on\":\"mac\"}"}]}});
        assert_eq!(exit_of(&ok), EXIT_APPROVED);
        let denied = json!({"result": {"isError": true,
            "content": [{"type": "text", "text": "denied by the user"}]}});
        assert_eq!(exit_of(&denied), EXIT_DENIED);
        let lease = json!({"result": {"isError": true,
            "content": [{"type": "text", "text": "lease expired: approve the renewal"}]}});
        assert_eq!(exit_of(&lease), EXIT_REFUSED);
        let locked = json!({"error": {"code": -32000, "message": "OnePass is locked"}});
        assert_eq!(exit_of(&locked), EXIT_UNAVAILABLE);
        let n = json!({"method": "notifications/progress", "params": {
            "message": "Approve on your Mac or iPhone. Code: kqmt"}});
        assert_eq!(code_in(&n).as_deref(), Some("kqmt"));
        assert_eq!(code_in(&json!({"params": {"message": "x"}})), None);
    }
}
