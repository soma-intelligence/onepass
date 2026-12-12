//! `open_mission` (agent fill missions spec 2026-12-01, section 3.1): the
//! agent names sites and quotes the user's request, the owner approves with
//! a strong gesture, and the audit log never holds the request text.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use onepass_guard::testing::{FakeClock, ScriptedApprover, dev_strong};
use onepass_guard::{Decision, Limits};
use onepass_mcp::tools::McpTools;
use onepass_mcp::{ClientInfo, Narrowing, Policy, RepoPort, ToolHost, ToolOutcome};
use serde_json::{Value, json};

const T0: i64 = 1_000_000;
const REQUEST: &str = "connecte-toi a GitHub pour moi";

struct H {
    tools: Tools,
    audit: SharedAudit,
    approver: Arc<ScriptedApprover>,
    clock: Arc<FakeClock>,
    data: DataDir,
}

fn build(answers: Vec<Decision>, limits: Limits) -> H {
    let repo = repo();
    let data = DataDir::new();
    let c = client(CLIENT_ID);
    data.pair(&c, &all_scopes(repo), T0 - 100);
    let clock = Arc::new(FakeClock::new(T0));
    let guards = guards_in(&data, c, Arc::new(dev_strong(true)), clock.clone(), limits);
    let approver = Arc::new(ScriptedApprover::new(answers));
    let audit = SharedAudit::default();
    let tools = McpTools::new(
        RepoPort(repo),
        Policy::default_for(&account_id()),
        Narrowing::default(),
        approver.clone(),
        Box::new(audit.clone()),
        None,
        guards,
    );
    H {
        tools,
        audit,
        approver,
        clock,
        data,
    }
}

fn open(h: &mut H, args: Value) -> ToolOutcome {
    let info = ClientInfo {
        name: "declared-name".into(),
        version: "1".into(),
    };
    h.tools
        .call(&info, "open_mission", args.as_object().unwrap())
}

fn args() -> Value {
    json!({"sites": ["github.com"], "user_request": REQUEST})
}

#[test]
fn open_mission_returns_id_after_strong_approval() {
    let mut h = build(vec![Decision::AllowOnce], loose_limits());
    let v = ok(open(&mut h, args()));
    let id = v["mission_id"].as_str().unwrap();
    assert_eq!(id.len(), 16);
    // The default duration is 60 minutes.
    assert_eq!(v["expires_at"], T0 + 3_600);
    let asked = h.approver.calls();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].action, "open_mission");
    assert!(asked[0].strong_required);
    assert!(!asked[0].remember_allowed);
    let shown: String = asked[0]
        .details
        .iter()
        .map(|(l, v)| format!("{l}={v}\n"))
        .collect();
    assert!(shown.contains(REQUEST), "{shown}");
    assert!(shown.contains("github.com"), "{shown}");
    assert!(shown.contains("60 min"), "{shown}");
}

#[test]
fn duration_and_duplicate_sites_are_honoured() {
    let mut h = build(vec![Decision::AllowOnce], loose_limits());
    let v = ok(open(
        &mut h,
        json!({"sites": ["GitHub.com", "github.com"], "user_request": REQUEST, "duration_min": 5}),
    ));
    assert_eq!(v["expires_at"], T0 + 300);
    let asked = h.approver.calls();
    let sites = asked[0].details.iter().find(|(l, _)| l == "sites").unwrap();
    assert_eq!(sites.1, "github.com");
}

#[test]
fn bad_site_refused_without_prompt() {
    let mut h = build(vec![Decision::AllowOnce; 4], loose_limits());
    for site in [
        "www.github.com",
        "https://github.com",
        "com",
        "github.com/x",
    ] {
        let m = refused(open(
            &mut h,
            json!({"sites": ["example.org", site], "user_request": REQUEST}),
        ));
        assert!(m.starts_with("bad_site: "), "{site}: {m}");
    }
    assert!(h.approver.calls().is_empty());
    assert!(h.audit.entries().iter().all(|e| e.outcome == "bad_site"));
}

#[test]
fn eleven_sites_refused_by_schema() {
    let mut h = build(vec![Decision::AllowOnce], loose_limits());
    let sites: Vec<String> = (0..11).map(|i| format!("site{i}.com")).collect();
    invalid(open(
        &mut h,
        json!({"sites": sites, "user_request": REQUEST}),
    ));
    assert!(h.approver.calls().is_empty());
}

#[test]
fn duration_241_refused_by_schema() {
    let mut h = build(vec![Decision::AllowOnce], loose_limits());
    for minutes in [4, 241] {
        invalid(open(
            &mut h,
            json!({"sites": ["github.com"], "user_request": REQUEST, "duration_min": minutes}),
        ));
    }
    assert!(h.approver.calls().is_empty());
}

#[test]
fn blank_request_is_refused_without_prompt() {
    let mut h = build(vec![Decision::AllowOnce], loose_limits());
    refused(open(
        &mut h,
        json!({"sites": ["github.com"], "user_request": "  \n"}),
    ));
    assert!(h.approver.calls().is_empty());
}

#[test]
fn denied_then_rate_limited_for_two_minutes() {
    let mut h = build(vec![Decision::Deny, Decision::AllowOnce], loose_limits());
    assert_eq!(refused(open(&mut h, args())), "denied by the user");
    assert_eq!(h.approver.calls().len(), 1);

    h.clock.advance(Duration::from_secs(60));
    let m = refused(open(&mut h, args()));
    assert!(m.starts_with("rate limited"), "{m}");
    assert_eq!(h.approver.calls().len(), 1);

    h.clock.advance(Duration::from_secs(61));
    ok(open(&mut h, args()));
    assert_eq!(h.approver.calls().len(), 2);
    let out: Vec<String> = h.audit.entries().into_iter().map(|e| e.outcome).collect();
    assert_eq!(out, ["refused", "rate_limited", "ok"]);
}

#[test]
fn audit_has_mission_opened_without_text() {
    let mut h = build(vec![Decision::Deny, Decision::AllowOnce], loose_limits());
    refused(open(&mut h, args()));
    h.clock.advance(Duration::from_secs(121));
    let v = ok(open(&mut h, args()));
    let hash = {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, REQUEST.as_bytes());
        data_encoding::HEXLOWER.encode(d.as_ref())
    };
    let entries = h.audit.entries();
    assert_eq!(entries[0].action, "mission_denied");
    assert_eq!(entries[1].action, "mission_opened");
    assert_eq!(entries[1].outcome, "ok");
    assert!(entries[1].field.as_ref().unwrap().contains(&hash));
    let log = format!("{entries:?}");
    assert!(!log.contains(REQUEST), "{log}");
    assert!(!log.contains("github.com"), "{log}");
    // The signed file does not hold the text either.
    let file = std::fs::read_to_string(h.data.missions()).unwrap();
    assert!(!file.contains(REQUEST), "{file}");
    assert!(file.contains(&hash));
    assert!(file.contains(v["mission_id"].as_str().unwrap()));
}

#[test]
fn a_second_mission_replaces_the_first_and_logs_it() {
    let mut h = build(vec![Decision::AllowOnce; 2], loose_limits());
    let first = ok(open(&mut h, args()));
    let second = ok(open(&mut h, args()));
    assert_ne!(first["mission_id"], second["mission_id"]);
    let entries = h.audit.entries();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(
        actions,
        ["mission_opened", "mission_closed", "mission_opened"]
    );
    assert_eq!(entries[1].outcome, "replaced");
    assert!(
        entries[1]
            .field
            .as_ref()
            .unwrap()
            .contains(first["mission_id"].as_str().unwrap())
    );
}

#[test]
fn expired_lease_refused() {
    let mut h = build(vec![Decision::AllowOnce], loose_limits());
    h.data.set_lease(CLIENT_ID, T0 - 100, T0 - 1);
    let m = refused(open(&mut h, args()));
    assert!(m.starts_with("lease expired"), "{m}");
    assert!(h.approver.calls().is_empty());
}
