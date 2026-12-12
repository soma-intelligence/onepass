//! Per-item agent policy (spec 2026-12-04, OP-38): what the item's own
//! rules add to the vault scopes and the grants. A refusal comes before any
//! prompt and any value read; every grant rule only narrows; an item
//! without a policy behaves as before.
// Helpers of the Unix-only tests below are unused on Windows.
#![cfg_attr(not(unix), allow(unused_imports, dead_code))]

mod common;

use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use onepass_core::model::{AgentPolicy, AgentPolicySlot, AgentTool, Item};
use onepass_core::store::MemoryStore;
use onepass_guard::testing::{FakeClock, ScriptedApprover, dev_strong};
use onepass_guard::{Decision, GrantStore};
use onepass_mcp::{
    ClientInfo, McpTools, Narrowing, Policy, RepoPort, Scope, ToolHost, ToolOutcome,
};
use serde_json::{Value, json};
use time::OffsetDateTime;

/// Start of the fake wall clock.
const T0: i64 = 1_800_000_000;

type PTools = McpTools<RepoPort<'static, MemoryStore>>;

struct H {
    tools: PTools,
    audit: SharedAudit,
    approver: Arc<ScriptedApprover>,
    clock: Arc<FakeClock>,
    grants: Arc<Mutex<GrantStore>>,
    _data: Rc<DataDir>,
}

/// Every scope on every vault, in the policy.
fn open_policy(repo: &onepass_core::repo::Repository<MemoryStore>) -> Policy {
    let mut p = Policy::default_for(&account_id());
    for v in repo.vaults().unwrap() {
        p.vaults
            .insert(v.id.to_string(), Scope::ALL.into_iter().collect());
    }
    p
}

fn build(answers: Vec<Decision>) -> H {
    let repo = repo();
    let policy = open_policy(repo);
    let data = Rc::new(DataDir::new());
    let c = client(CLIENT_ID);
    data.pair(&c, &all_scopes(repo), T0 - 100);
    let clock = Arc::new(FakeClock::new(T0));
    let guards = guards_in(
        &data,
        c,
        Arc::new(dev_strong(true)),
        clock.clone(),
        loose_limits(),
    );
    let grants = guards.grants.clone();
    let approver = Arc::new(ScriptedApprover::new(answers));
    let audit = SharedAudit::default();
    let tools = McpTools::new(
        RepoPort(repo),
        policy,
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
        grants,
        _data: data,
    }
}

fn hcall(h: &mut H, name: &str, args: Value) -> ToolOutcome {
    let info = ClientInfo {
        name: "declared-name".into(),
        version: "1".into(),
    };
    h.tools.call(&info, name, args.as_object().unwrap())
}

/// Sets the agent policy of the live item `title` of `Dev`.
fn set_policy(h: &mut H, title: &str, slot: AgentPolicySlot) {
    let repo = &mut *h.tools.port_mut().0;
    let v = vault(repo, "Dev");
    let mut item: Item = repo
        .items(&v)
        .unwrap()
        .into_iter()
        .find(|i| i.title == title && i.trashed_at.is_none())
        .unwrap();
    item.agent_policy = slot;
    repo.save_item(&v, item).unwrap();
}

fn policy(p: AgentPolicy) -> AgentPolicySlot {
    AgentPolicySlot::Set(p)
}

fn outcomes(audit: &SharedAudit) -> Vec<String> {
    audit.entries().into_iter().map(|e| e.outcome).collect()
}

fn decisions(audit: &SharedAudit) -> Vec<String> {
    audit.entries().into_iter().map(|e| e.decision).collect()
}

fn run_args(cmd: &[&str]) -> Value {
    json!({"command": cmd, "env": {"T": "onepass://Dev/GitHub/password"}})
}

const REVEAL: &str = "onepass://Dev/GitHub/password";

fn grants_text(h: &H) -> String {
    std::fs::read_to_string(h._data.grants()).unwrap_or_default()
}

#[test]
fn a_blocked_item_is_refused_before_any_prompt() {
    let mut h = build(vec![Decision::AllowOnce; 4]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            blocked: true,
            ..AgentPolicy::default()
        }),
    );
    let m = refused(hcall(&mut h, "reveal_secret", json!({"reference": REVEAL})));
    assert_eq!(m, "agent_policy: blocked by the item's agent policy");
    #[cfg(unix)]
    {
        let m = refused(hcall(&mut h, "run_with_secrets", run_args(&["/bin/echo"])));
        assert!(m.starts_with("agent_policy: blocked"), "{m}");
    }
    assert!(h.approver.calls().is_empty());
    assert!(outcomes(&h.audit).iter().all(|o| o == "agent_policy"));
    assert!(decisions(&h.audit).iter().all(|d| d == "policy"));
    // Metadata tools still list the item: only uses are governed.
    ok(hcall(&mut h, "list_items", json!({})));
}

#[test]
fn an_unreadable_policy_refuses_agents() {
    let mut h = build(vec![Decision::AllowOnce]);
    set_policy(&mut h, "GitHub", AgentPolicySlot::Unreadable(vec![9, 1, 2]));
    let m = refused(hcall(&mut h, "reveal_secret", json!({"reference": REVEAL})));
    assert!(m.starts_with("agent_policy: unreadable"), "{m}");
    assert!(h.approver.calls().is_empty());
}

#[test]
fn clients_and_tools_restrict() {
    let mut h = build(vec![Decision::AllowOnce; 4]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            clients: vec!["team:OTHER:com.example.other".into()],
            ..AgentPolicy::default()
        }),
    );
    let m = refused(hcall(&mut h, "reveal_secret", json!({"reference": REVEAL})));
    assert!(m.starts_with("agent_policy: client"), "{m}");
    // The refusal never names who is allowed.
    assert!(!m.contains("OTHER"));
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            clients: vec![CLIENT_ID.into()],
            tools: vec![AgentTool::RunWithSecrets],
            ..AgentPolicy::default()
        }),
    );
    let m = refused(hcall(&mut h, "reveal_secret", json!({"reference": REVEAL})));
    assert!(m.starts_with("agent_policy: tool"), "{m}");
    assert!(h.approver.calls().is_empty());
    #[cfg(unix)]
    ok(hcall(&mut h, "run_with_secrets", run_args(&["/bin/echo"])));
}

#[test]
#[cfg(unix)]
fn programs_bind_run_with_secrets() {
    let mut h = build(vec![Decision::AllowOnce; 2]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            programs: vec!["echo".into()],
            ..AgentPolicy::default()
        }),
    );
    let m = refused(hcall(
        &mut h,
        "run_with_secrets",
        run_args(&["/usr/bin/true"]),
    ));
    assert!(m.starts_with("agent_policy: program"), "{m}");
    assert!(h.approver.calls().is_empty());
    ok(hcall(
        &mut h,
        "run_with_secrets",
        run_args(&["/bin/echo", "hi"]),
    ));
    assert_eq!(h.approver.calls().len(), 1);
}

#[test]
#[cfg(unix)]
fn without_policy_grants_work_as_before_and_carry_no_counts() {
    let mut h = build(vec![Decision::AllowFor(Duration::from_secs(300))]);
    let args = run_args(&["/bin/echo", "hi"]);
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    ok(hcall(&mut h, "run_with_secrets", args));
    assert_eq!(decisions(&h.audit), ["grant_5m", "remembered"]);
    let g = h.grants.lock().unwrap().list(&signer(), &*h.clock).unwrap();
    assert_eq!((g[0].uses, g[0].items.len()), (0, 0));
    assert!(!grants_text(&h).is_empty());
}

#[test]
#[cfg(unix)]
fn every_use_never_remembers() {
    let mut h = build(vec![Decision::AllowFor(Duration::from_secs(900)); 2]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            every_use: true,
            ..AgentPolicy::default()
        }),
    );
    let args = run_args(&["/bin/echo", "hi"]);
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    ok(hcall(&mut h, "run_with_secrets", args));
    assert_eq!(h.approver.calls().len(), 2);
    assert!(!h.approver.calls()[0].remember_allowed);
    assert_eq!(decisions(&h.audit), ["once", "once"]);
    assert!(
        h.grants
            .lock()
            .unwrap()
            .list(&signer(), &*h.clock)
            .unwrap()
            .is_empty()
    );
}

#[test]
#[cfg(unix)]
fn the_item_caps_a_grant_lifetime() {
    let mut h = build(vec![
        Decision::AllowFor(Duration::from_secs(3600)),
        Decision::AllowOnce,
    ]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            grant_ttl_secs: Some(120),
            ..AgentPolicy::default()
        }),
    );
    let args = run_args(&["/bin/echo", "hi"]);
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    let g = h.grants.lock().unwrap().list(&signer(), &*h.clock).unwrap();
    assert_eq!(g[0].expires_at - g[0].created_at, 120);
    h.clock.advance(Duration::from_secs(119));
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    h.clock.advance(Duration::from_secs(2));
    ok(hcall(&mut h, "run_with_secrets", args));
    assert_eq!(h.approver.calls().len(), 2);
    assert_eq!(outcomes(&h.audit), ["ok", "ok", "grant_expired", "ok"]);
}

#[test]
#[cfg(unix)]
fn a_policy_tightened_after_the_grant_applies_at_the_next_call() {
    let mut h = build(vec![
        Decision::AllowFor(Duration::from_secs(3600)),
        Decision::AllowOnce,
    ]);
    let args = run_args(&["/bin/echo", "hi"]);
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    h.clock.advance(Duration::from_secs(600));
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            grant_ttl_secs: Some(300),
            ..AgentPolicy::default()
        }),
    );
    ok(hcall(&mut h, "run_with_secrets", args));
    assert_eq!(h.approver.calls().len(), 2);
    assert_eq!(outcomes(&h.audit)[1], "grant_expired");
}

#[test]
#[cfg(unix)]
fn a_grant_covers_at_most_the_item_s_uses() {
    let mut h = build(vec![
        Decision::AllowFor(Duration::from_secs(900)),
        Decision::AllowOnce,
    ]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            grant_max_uses: Some(3),
            ..AgentPolicy::default()
        }),
    );
    let args = run_args(&["/bin/echo", "hi"]);
    for _ in 0..3 {
        ok(hcall(&mut h, "run_with_secrets", args.clone()));
    }
    let g = h.grants.lock().unwrap().list(&signer(), &*h.clock).unwrap();
    assert_eq!(g[0].uses, 3);
    assert_eq!(g[0].items.len(), 1);
    ok(hcall(&mut h, "run_with_secrets", args));
    assert_eq!(h.approver.calls().len(), 2);
    assert_eq!(
        decisions(&h.audit),
        ["grant_15m", "remembered", "remembered", "policy", "once"]
    );
    assert_eq!(outcomes(&h.audit)[3], "grant_expired");
    // The spent grant is revoked so it never shadows a newer one.
    let g = h.grants.lock().unwrap().list(&signer(), &*h.clock).unwrap();
    assert!(g.is_empty());
}

#[test]
#[cfg(unix)]
fn the_hourly_cap_counts_unattended_uses() {
    let mut h = build(vec![
        Decision::AllowFor(Duration::from_secs(3600)),
        Decision::AllowOnce,
        Decision::AllowOnce,
    ]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            rate_per_hour: Some(2),
            ..AgentPolicy::default()
        }),
    );
    let args = run_args(&["/bin/echo", "hi"]);
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    // Two uses counted this hour: the third is asked.
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    assert_eq!(h.approver.calls().len(), 2);
    assert_eq!(outcomes(&h.audit)[2], "grant_rate_capped");
    // An hour later the grant has ended anyway; the window has moved on.
    h.clock.advance(Duration::from_secs(1800));
    ok(hcall(&mut h, "run_with_secrets", args));
    assert_eq!(h.approver.calls().len(), 3);
}

#[test]
#[cfg(unix)]
fn revoking_agent_access_on_the_item_voids_older_grants() {
    let mut h = build(vec![
        Decision::AllowFor(Duration::from_secs(900)),
        Decision::AllowFor(Duration::from_secs(900)),
    ]);
    let args = run_args(&["/bin/echo", "hi"]);
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    h.clock.advance(Duration::from_secs(10));
    let mut slot = AgentPolicySlot::None;
    slot.revoke(OffsetDateTime::from_unix_timestamp(T0 + 5).unwrap());
    set_policy(&mut h, "GitHub", slot);
    ok(hcall(&mut h, "run_with_secrets", args.clone()));
    assert_eq!(h.approver.calls().len(), 2);
    assert_eq!(outcomes(&h.audit)[1], "grant_revoked");
    // The new grant, made after the revocation, covers the next call.
    ok(hcall(&mut h, "run_with_secrets", args));
    assert_eq!(h.approver.calls().len(), 2);
}

#[test]
fn reveal_and_totp_are_governed_too() {
    let mut h = build(vec![Decision::AllowOnce; 2]);
    add_mail_h(&mut h);
    set_policy(
        &mut h,
        "Mail",
        policy(AgentPolicy {
            tools: vec![AgentTool::RevealSecret],
            ..AgentPolicy::default()
        }),
    );
    let m = refused(hcall(
        &mut h,
        "totp_code",
        json!({"reference": "onepass://Dev/Mail/totp"}),
    ));
    assert!(m.starts_with("agent_policy: tool"), "{m}");
    ok(hcall(
        &mut h,
        "reveal_secret",
        json!({"reference": "onepass://Dev/Mail/password"}),
    ));
}

#[test]
#[cfg(unix)]
fn fill_template_is_governed() {
    let mut h = build(vec![Decision::AllowOnce]);
    set_policy(
        &mut h,
        "GitHub",
        policy(AgentPolicy {
            tools: vec![AgentTool::RunWithSecrets],
            ..AgentPolicy::default()
        }),
    );
    let dir = tempfile::tempdir().unwrap();
    let tpl = dir.path().join("tpl.txt");
    std::fs::write(&tpl, "pw={{ onepass://Dev/GitHub/password }}\n").unwrap();
    let out = dir.path().join("out.txt");
    let m = refused(hcall(
        &mut h,
        "fill_template",
        json!({"template_path": tpl, "output_path": out}),
    ));
    assert!(m.starts_with("agent_policy: tool"), "{m}");
    assert!(!out.exists());
}

fn add_mail_h(h: &mut H) {
    add_mail(&mut h.tools, false);
}
