//! `rotate_secret` (OP-26): approval, write scope, automatic providers only,
//! and an answer that never carries the new value. Provider calls go to
//! the scripted HTTP of `onepass_core::secret_rotation::testing`.

mod common;

use std::sync::Arc;

use common::*;
use onepass_core::model::{FieldValue, ItemType, new_item};
use onepass_core::secret_rotation::testing::MockHttp;
use onepass_core::secret_rotation::{Method, Policy as RotationPolicy, ProviderKind};
use onepass_guard::Decision;
use onepass_guard::testing::ScriptedApprover;
use onepass_mcp::Scope;
use serde_json::json;
use zeroize::Zeroizing;

const OLD: &str = "FAKE-OLD-OPENAI-KEY";
const NEW: &str = "FAKE-NEW-OPENAI-KEY";
const ADMIN: &str = "FAKE-ADMIN-OPENAI-KEY";
const SA: &str = "https://api.openai.com/v1/organization/projects/proj_1/service_accounts";

fn setup(
    provider: ProviderKind,
    answers: Vec<Decision>,
) -> (Tools, Arc<ScriptedApprover>, Arc<MockHttp>) {
    let a = Arc::new(ScriptedApprover::new(answers));
    let (t, _) = tools_with_policy(|r| policy_with(r, &[("Dev", &[Scope::Write])]), a.clone());
    let http = Arc::new(MockHttp::new());
    let mut t = t.with_rotation_http(Box::new(http.clone()));
    let dev = vault_id(&mut t, "Dev");
    let mut admin = new_item(ItemType::ApiCredential, dev, "OpenAI admin");
    admin.field_mut("service").unwrap().value = FieldValue::Text("OpenAI".into());
    admin.field_mut("key").unwrap().value = FieldValue::Concealed(Zeroizing::new(ADMIN.into()));
    let admin_id = add_item(&mut t, "Dev", admin);
    let mut key = new_item(ItemType::ApiCredential, dev, "OpenAI prod");
    key.field_mut("service").unwrap().value = FieldValue::Text("OpenAI".into());
    key.field_mut("key").unwrap().value = FieldValue::Concealed(Zeroizing::new(OLD.into()));
    let mut p = RotationPolicy::new(provider);
    p.admin = Some(admin_id);
    p.grace_days = 7;
    p.params.insert("project_id".into(), "proj_1".into());
    p.write(&mut key);
    add_item(&mut t, "Dev", key);
    (t, a, http)
}

#[test]
fn rotates_after_approval_and_returns_no_value() {
    let (mut t, a, http) = setup(ProviderKind::OpenAi, vec![Decision::AllowOnce]);
    http.expect(
        Method::Post,
        SA,
        200,
        &format!(r#"{{"id":"svc_new","api_key":{{"value":"{NEW}"}}}}"#),
    )
    .expect(Method::Get, "https://api.openai.com/v1/models", 200, "{}");
    let v = ok(call(
        &mut t,
        "rotate_secret",
        json!({"reference": "onepass://Dev/OpenAI prod/key"}),
    ));
    http.assert_done();
    let text = v.to_string();
    for s in [OLD, NEW, ADMIN] {
        assert!(!text.contains(s), "{text}");
    }
    assert_eq!(v["provider"], "openai");
    assert!(v["old_key"].as_str().unwrap().starts_with("valid until "));
    assert!(v["reference"].as_str().unwrap().ends_with("/key"));
    let calls = a.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].action, "rotate_secret");
    assert!(!calls[0].remember_allowed);

    // The vault holds the new key.
    let repo = &mut *t.port_mut().0;
    let dev = vault(repo, "Dev");
    let item = repo
        .items(&dev)
        .unwrap()
        .into_iter()
        .find(|i| i.title == "OpenAI prod")
        .unwrap();
    match &item.field("key").unwrap().value {
        FieldValue::Concealed(v) => assert_eq!(v.as_str(), NEW),
        other => panic!("{other:?}"),
    }
}

#[test]
fn denied_calls_nothing() {
    let (mut t, _, http) = setup(ProviderKind::OpenAi, vec![Decision::Deny]);
    refused(call(
        &mut t,
        "rotate_secret",
        json!({"reference": "onepass://Dev/OpenAI prod/key"}),
    ));
    http.assert_done();
    assert!(http.seen().is_empty());
}

#[test]
fn assisted_provider_and_scope_refused_before_asking() {
    let (mut t, a, http) = setup(ProviderKind::Stripe, vec![]);
    let m = refused(call(
        &mut t,
        "rotate_secret",
        json!({"reference": "onepass://Dev/OpenAI prod/key"}),
    ));
    assert!(m.contains("app or the CLI"), "{m}");
    // No rotation policy at all.
    let m = refused(call(
        &mut t,
        "rotate_secret",
        json!({"reference": "onepass://Dev/OpenAI admin/key"}),
    ));
    assert!(m.contains("no rotation policy"), "{m}");
    // A vault without the write scope.
    let m = refused(call(
        &mut t,
        "rotate_secret",
        json!({"reference": "onepass://Shared/Anything/key"}),
    ));
    assert!(!m.is_empty());
    assert!(a.calls().is_empty());
    assert!(http.seen().is_empty());
}
