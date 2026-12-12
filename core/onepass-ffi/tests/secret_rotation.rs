//! Rotation of API keys over the UniFFI surface (OP-26). Provider calls
//! go to the scripted HTTP of `onepass_core::secret_rotation::testing`:
//! nothing leaves the process. Every value is fake. Run with
//! `--features dev-fast-kdf`.

use std::sync::Arc;

use onepass_core::secret_rotation::Method;
use onepass_core::secret_rotation::testing::MockHttp;
use onepass_ffi::*;
use tempfile::TempDir;

const FAST: FfiKdfParams = FfiKdfParams {
    m_kib: 8192,
    t: 1,
    p: 1,
};

const SA: &str = "https://api.openai.com/v1/organization/projects/proj_1/service_accounts";

struct Fixture {
    _dir: TempDir,
    session: Arc<Session>,
    vault_id: String,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("onepass.db").to_string_lossy().into_owned();
    let created = create_account_with_kdf(path, "Café-étoile".into(), FAST).unwrap();
    let vault_id = created.session.vaults().unwrap()[0].id.clone();
    Fixture {
        _dir: dir,
        session: created.session,
        vault_id,
    }
}

fn api_key(fx: &Fixture, title: &str, key: &str) -> FfiItem {
    let mut item = fx
        .session
        .new_item(
            fx.vault_id.clone(),
            FfiItemType::ApiCredential,
            title.into(),
        )
        .unwrap();
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        match f.id.as_str() {
            "service" => {
                f.value = FfiFieldValue::Text {
                    value: "Example".into(),
                }
            }
            "key" => f.value = FfiFieldValue::Concealed { value: key.into() },
            _ => {}
        }
    }
    fx.session.save_item(item).unwrap()
}

fn key_of(fx: &Fixture, item_id: &str) -> String {
    let item = fx
        .session
        .item(fx.vault_id.clone(), item_id.into())
        .unwrap();
    item.sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.id == "key")
        .map(|f| match &f.value {
            FfiFieldValue::Concealed { value } => value.clone(),
            other => panic!("{other:?}"),
        })
        .unwrap()
}

fn policy(provider: FfiRotationProvider, admin: Option<String>, grace: u16) -> FfiRotationPolicy {
    FfiRotationPolicy {
        provider,
        admin_item_id: admin,
        field: "key".into(),
        interval_days: Some(30),
        warn_days: 7,
        grace_days: grace,
        key_id: None,
        params: vec![FfiRotationParam {
            name: "project_id".into(),
            value: "proj_1".into(),
        }],
    }
}

#[test]
fn providers_are_listed() {
    let all = secret_rotation_providers();
    assert_eq!(all.len(), 6);
    let openai = all.iter().find(|p| p.id == "openai").unwrap();
    assert!(openai.automatic);
    assert_eq!(openai.required_params, vec!["project_id".to_owned()]);
    assert!(!all.iter().find(|p| p.id == "stripe").unwrap().automatic);
}

#[test]
fn policy_round_trip_and_clear() {
    let fx = fixture();
    let k = api_key(&fx, "Deploy", "FAKE-OLD-0001");
    assert_eq!(
        fx.session
            .secret_rotation_info(fx.vault_id.clone(), k.id.clone())
            .unwrap(),
        None
    );

    let mut p = policy(FfiRotationProvider::OpenAi, None, 7);
    p.params.clear();
    fx.session
        .secret_rotation_set_policy(fx.vault_id.clone(), k.id.clone(), Some(p.clone()))
        .unwrap();
    let info = fx
        .session
        .secret_rotation_info(fx.vault_id.clone(), k.id.clone())
        .unwrap()
        .unwrap();
    assert_eq!(info.policy, p);
    assert!(info.automatic);
    assert_eq!(info.status, FfiRotationStatus::Never);
    assert_eq!(info.missing_params, vec!["project_id".to_owned()]);
    assert!(info.history.is_empty());
    // The interval also lands on the item.
    let item = fx.session.item(fx.vault_id.clone(), k.id.clone()).unwrap();
    assert_eq!(item.rotate_every_days, Some(30));

    // Bad arguments.
    let mut bad = p.clone();
    bad.field = " ".into();
    assert!(
        fx.session
            .secret_rotation_set_policy(fx.vault_id.clone(), k.id.clone(), Some(bad))
            .is_err()
    );
    let mut own = p.clone();
    own.admin_item_id = Some(k.id.clone());
    assert!(
        fx.session
            .secret_rotation_set_policy(fx.vault_id.clone(), k.id.clone(), Some(own))
            .is_err()
    );

    fx.session
        .secret_rotation_set_policy(fx.vault_id.clone(), k.id.clone(), None)
        .unwrap();
    assert_eq!(
        fx.session
            .secret_rotation_info(fx.vault_id.clone(), k.id.clone())
            .unwrap(),
        None
    );
}

#[test]
fn openai_rotation_keeps_old_for_grace_and_never_returns_values() {
    let fx = fixture();
    let admin = api_key(&fx, "OpenAI admin", "FAKE-ADMIN-0001");
    let k = api_key(&fx, "OpenAI prod", "FAKE-OLD-0001");
    fx.session
        .secret_rotation_set_policy(
            fx.vault_id.clone(),
            k.id.clone(),
            Some(policy(
                FfiRotationProvider::OpenAi,
                Some(admin.id.clone()),
                7,
            )),
        )
        .unwrap();

    let http = MockHttp::new();
    http.expect(
        Method::Post,
        SA,
        200,
        r#"{"id":"svc_new","api_key":{"value":"FAKE-NEW-0002"}}"#,
    )
    .expect(Method::Get, "https://api.openai.com/v1/models", 200, "{}");
    let r = fx
        .session
        .secret_rotation_rotate_using(fx.vault_id.clone(), k.id.clone(), None, &http)
        .unwrap();
    http.assert_done();
    assert!(r.ok, "{r:?}");
    assert!(!format!("{r:?}").contains("FAKE-"));
    assert_eq!(r.old_key, FfiOldKey::Deferred);
    assert!(r.old_key_until.is_some());
    assert_eq!(key_of(&fx, &k.id), "FAKE-NEW-0002");
    // The admin key went out as the bearer, not the rotated one.
    assert_eq!(
        http.seen()[0].header("authorization"),
        Some("Bearer FAKE-ADMIN-0001")
    );

    let info = fx
        .session
        .secret_rotation_info(fx.vault_id.clone(), k.id.clone())
        .unwrap()
        .unwrap();
    assert!(!format!("{info:?}").contains("FAKE-"));
    assert_eq!(info.status, FfiRotationStatus::Ok);
    assert_eq!(info.policy.key_id.as_deref(), Some("svc_new"));
    assert_eq!(info.history.len(), 1);
    assert_eq!(info.history[0].revocation, FfiRotationRevocation::Pending);
    assert!(info.history[0].value_kept);
    // Still within its grace period: not pending revocation yet.
    assert_eq!(info.revoke_pending, 0);

    // Nothing due yet: the due pass calls nothing.
    let idle = MockHttp::new();
    let sum = fx.session.secret_rotation_run_due_using(&idle).unwrap();
    idle.assert_done();
    assert_eq!(sum.rotated + sum.revoked + sum.failed, 0);

    // One reminder for the next rotation, none for the admin key.
    let rem = fx.session.secret_rotation_reminders(60).unwrap();
    assert_eq!(rem.len(), 1, "{rem:?}");
    assert_eq!(rem[0].item_id, k.id);
    assert_eq!(rem[0].kind, FfiRotationReminderKind::Rotation);
}

#[test]
fn failed_verify_is_a_result_and_keeps_the_old_key() {
    let fx = fixture();
    let admin = api_key(&fx, "OpenAI admin", "FAKE-ADMIN-0001");
    let k = api_key(&fx, "OpenAI prod", "FAKE-OLD-0001");
    fx.session
        .secret_rotation_set_policy(
            fx.vault_id.clone(),
            k.id.clone(),
            Some(policy(
                FfiRotationProvider::OpenAi,
                Some(admin.id.clone()),
                0,
            )),
        )
        .unwrap();
    let http = MockHttp::new();
    http.expect(
        Method::Post,
        SA,
        200,
        r#"{"id":"svc_new","api_key":{"value":"FAKE-NEW-0002"}}"#,
    )
    .expect(Method::Get, "https://api.openai.com/v1/models", 401, "{}")
    .expect(Method::Delete, &format!("{SA}/svc_new"), 200, "{}");
    let r = fx
        .session
        .secret_rotation_rotate_using(fx.vault_id.clone(), k.id.clone(), None, &http)
        .unwrap();
    http.assert_done();
    assert!(!r.ok);
    assert_eq!(r.error_code, "verify_failed");
    assert_eq!(key_of(&fx, &k.id), "FAKE-OLD-0001");
    let info = fx
        .session
        .secret_rotation_info(fx.vault_id.clone(), k.id.clone())
        .unwrap()
        .unwrap();
    assert_eq!(
        info.status,
        FfiRotationStatus::Failed {
            code: "verify_failed".into()
        }
    );
}

#[test]
fn manual_rotation_then_confirmed_revocation() {
    let fx = fixture();
    let k = api_key(&fx, "Vendor", "FAKE-OLD-0001");
    let mut p = policy(FfiRotationProvider::Manual, None, 0);
    p.params.clear();
    fx.session
        .secret_rotation_set_policy(fx.vault_id.clone(), k.id.clone(), Some(p))
        .unwrap();
    let http = MockHttp::new();
    // Assisted: no value, nothing happens.
    let r = fx
        .session
        .secret_rotation_rotate_using(fx.vault_id.clone(), k.id.clone(), None, &http)
        .unwrap();
    assert!(!r.ok);
    assert_eq!(r.error_code, "needs_value");
    let r = fx
        .session
        .secret_rotation_rotate_using(
            fx.vault_id.clone(),
            k.id.clone(),
            Some("FAKE-NEW-0002".into()),
            &http,
        )
        .unwrap();
    http.assert_done();
    assert!(http.seen().is_empty());
    assert!(r.ok, "{r:?}");
    assert_eq!(r.old_key, FfiOldKey::Manual);
    assert_eq!(key_of(&fx, &k.id), "FAKE-NEW-0002");
    let info = fx
        .session
        .secret_rotation_info(fx.vault_id.clone(), k.id.clone())
        .unwrap()
        .unwrap();
    assert_eq!(info.status, FfiRotationStatus::ManualRevoke);
    let idx = info.history[0].index;
    assert!(
        fx.session
            .secret_rotation_confirm_revoked(fx.vault_id.clone(), k.id.clone(), 99)
            .is_err()
    );
    fx.session
        .secret_rotation_confirm_revoked(fx.vault_id.clone(), k.id.clone(), idx)
        .unwrap();
    let info = fx
        .session
        .secret_rotation_info(fx.vault_id.clone(), k.id.clone())
        .unwrap()
        .unwrap();
    assert_eq!(info.status, FfiRotationStatus::Ok);
    assert!(!info.history[0].value_kept);
    assert_eq!(info.history[0].revocation, FfiRotationRevocation::Revoked);
}
