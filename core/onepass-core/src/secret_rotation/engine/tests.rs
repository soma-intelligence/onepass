//! Engine tests over the scripted HTTP. Every value is fake.

use time::macros::{date, datetime};
use zeroize::Zeroizing;

use super::*;
use crate::model::new_item;
use crate::secret_rotation::confirm_manual_revoke;
use crate::secret_rotation::http::{HttpError, HttpResponse, Method};
use crate::secret_rotation::testing::MockHttp;

const NOW: OffsetDateTime = datetime!(2026-11-29 10:00 UTC);
const OLD: &str = "FAKE-OLD-KEY-0001";
const NEW: &str = "FAKE-NEW-KEY-0002";
const ADMIN: &str = "FAKE-ADMIN-KEY-0003";
const SA_LIST: &str = "https://api.openai.com/v1/organization/projects/proj_1/service_accounts";

fn concealed(s: &str) -> FieldValue {
    FieldValue::Concealed(Zeroizing::new(s.into()))
}

fn target(provider: ProviderKind, grace: u16) -> Item {
    let mut item = new_item(ItemType::ApiCredential, Id([1; 16]), "Prod key");
    item.created_at = datetime!(2026-01-01 0:00 UTC);
    item.field_mut("key").unwrap().value = concealed(OLD);
    let mut p = Policy::new(provider);
    p.grace_days = grace;
    p.interval_days = Some(90);
    p.write(&mut item);
    item
}

fn admin_item(fields: &[(&str, FieldValue)]) -> Item {
    let mut a = new_item(ItemType::ApiCredential, Id([1; 16]), "Admin");
    for (id, v) in fields {
        a.field_mut(id).unwrap().value = v.clone();
    }
    a
}

fn set_policy(item: &mut Item, f: impl FnOnce(&mut Policy)) {
    let mut p = Policy::read(item).unwrap();
    f(&mut p);
    p.write(item);
}

fn key_of(item: &Item) -> String {
    match &item.field("key").unwrap().value {
        FieldValue::Concealed(v) => v.to_string(),
        other => panic!("{other:?}"),
    }
}

fn no_secret(s: &str) {
    for v in [OLD, NEW, ADMIN] {
        assert!(!s.contains(v), "secret leaked: {s}");
    }
}

struct Saves {
    count: u32,
    fail: bool,
    last: Option<Item>,
}

impl Saves {
    fn ok() -> Saves {
        Saves {
            count: 0,
            fail: false,
            last: None,
        }
    }
    fn failing() -> Saves {
        Saves {
            count: 0,
            fail: true,
            last: None,
        }
    }
    fn f(&mut self) -> impl FnMut(&Item) -> crate::Result<()> + '_ {
        |item: &Item| {
            self.count += 1;
            self.last = Some(item.clone());
            if self.fail {
                Err(crate::Error::Conflict)
            } else {
                Ok(())
            }
        }
    }
}

fn openai(grace: u16) -> (Item, Item) {
    let mut t = target(ProviderKind::OpenAi, grace);
    let admin = admin_item(&[("key", concealed(ADMIN))]);
    set_policy(&mut t, |p| {
        p.admin = Some(admin.id);
        p.key_id = Some("svc_old".into());
        p.params.insert("project_id".into(), "proj_1".into());
    });
    (t, admin)
}

fn sa_body(id: &str, value: &str) -> String {
    format!(
        r#"{{"object":"organization.project.service_account","id":"{id}","name":"x","role":"member","api_key":{{"object":"organization.project.service_account.api_key","value":"{value}","name":"Secret Key","id":"key_1"}}}}"#
    )
}

#[test]
fn openai_rotates_and_revokes_at_once() {
    let (mut t, admin) = openai(0);
    let http = MockHttp::new();
    http.expect(Method::Post, SA_LIST, 200, &sa_body("svc_new", NEW))
        .expect(Method::Get, "https://api.openai.com/v1/models", 200, "{}")
        .expect(Method::Delete, &format!("{SA_LIST}/svc_old"), 200, "{}");
    let mut saves = Saves::ok();
    let report = rotate(&mut t, Some(&admin), &http, NOW, None, &mut saves.f()).unwrap();
    http.assert_done();
    assert_eq!(saves.count, 2);
    assert_eq!(report.old, OldKey::Revoked);
    assert_eq!(report.rotated_on, date!(2026 - 11 - 29));
    assert_eq!(report.next_due, Some(date!(2027 - 02 - 27)));
    assert_eq!(key_of(&t), NEW);
    let seen = http.seen();
    assert_eq!(
        seen[0].header("authorization"),
        Some(&*format!("Bearer {ADMIN}"))
    );
    assert!(seen[0].body.contains("Cleon Prod key 2026-11-29"));
    assert_eq!(
        seen[1].header("authorization"),
        Some(&*format!("Bearer {NEW}"))
    );
    assert_eq!(
        seen[2].header("authorization"),
        Some(&*format!("Bearer {ADMIN}"))
    );
    let p = Policy::read(&t).unwrap();
    assert_eq!(p.status, Status::Ok);
    assert_eq!(p.key_id.as_deref(), Some("svc_new"));
    assert_eq!(p.last, Some(date!(2026 - 11 - 29)));
    let h = history(&t);
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].revocation, Revocation::Revoked);
    assert!(!h[0].has_value, "revoked value must be erased");
    assert_eq!(h[0].key_id.as_deref(), Some("svc_old"));
    assert!(
        matches!(t.field("created_on").unwrap().value, FieldValue::Date(d) if d == date!(2026 - 11 - 29))
    );
    no_secret(&format!("{report:?}"));
    no_secret(&format!("{:?}", state(&t, date!(2026 - 11 - 29))));
}

#[test]
fn openai_failed_verify_rolls_back() {
    let (mut t, admin) = openai(7);
    let before = key_of(&t);
    let http = MockHttp::new();
    http.expect(Method::Post, SA_LIST, 200, &sa_body("svc_new", NEW))
        .expect(
            Method::Get,
            "https://api.openai.com/v1/models",
            401,
            r#"{"error":"FAKE-NEW-KEY-0002 invalid"}"#,
        )
        .expect(Method::Delete, &format!("{SA_LIST}/svc_new"), 200, "{}");
    let mut saves = Saves::ok();
    let err = rotate(&mut t, Some(&admin), &http, NOW, None, &mut saves.f()).unwrap_err();
    http.assert_done();
    assert_eq!(err, RotationError::VerifyFailed);
    assert_eq!(key_of(&t), before);
    assert!(history(&t).is_empty());
    assert_eq!(
        Policy::read(&t).unwrap().status,
        Status::Failed("verify_failed".into())
    );
    assert_eq!(saves.count, 1);
    no_secret(&format!("{err} {err:?} {}", err.code()));
}

#[test]
fn failed_rollback_is_reported() {
    let (mut t, admin) = openai(7);
    let http = MockHttp::new();
    http.expect(Method::Post, SA_LIST, 200, &sa_body("svc_new", NEW))
        .expect(Method::Get, "https://api.openai.com/v1/models", 401, "{}")
        .expect(Method::Delete, &format!("{SA_LIST}/svc_new"), 500, "{}");
    let err = rotate(&mut t, Some(&admin), &http, NOW, None, &mut Saves::ok().f()).unwrap_err();
    assert_eq!(err, RotationError::RollbackFailed);
    assert_eq!(key_of(&t), OLD);
}

#[test]
fn failed_save_restores_and_revokes_new() {
    let (mut t, admin) = openai(7);
    let before = t.clone();
    let http = MockHttp::new();
    http.expect(Method::Post, SA_LIST, 200, &sa_body("svc_new", NEW))
        .expect(Method::Get, "https://api.openai.com/v1/models", 200, "{}")
        .expect(Method::Delete, &format!("{SA_LIST}/svc_new"), 404, "{}");
    let err = rotate(
        &mut t,
        Some(&admin),
        &http,
        NOW,
        None,
        &mut Saves::failing().f(),
    )
    .unwrap_err();
    http.assert_done();
    assert_eq!(err, RotationError::SaveFailed);
    assert_eq!(t, before);
}

#[test]
fn grace_defers_then_revoke_due() {
    let (mut t, admin) = openai(7);
    let http = MockHttp::new();
    http.expect(Method::Post, SA_LIST, 200, &sa_body("svc_new", NEW))
        .expect(Method::Get, "https://api.openai.com/v1/models", 200, "{}");
    let report = rotate(&mut t, Some(&admin), &http, NOW, None, &mut Saves::ok().f()).unwrap();
    http.assert_done();
    assert_eq!(report.old, OldKey::Deferred(date!(2026 - 12 - 06)));
    let h = history(&t);
    assert!(h[0].has_value);
    assert_eq!(previous_value(&t, h[0].index).unwrap().as_str(), OLD);

    // Before the end of the grace period: nothing.
    let quiet = MockHttp::new();
    let mut saves = Saves::ok();
    let s = revoke_due(
        &mut t,
        Some(&admin),
        &quiet,
        datetime!(2026-12-05 9:00 UTC),
        &mut saves.f(),
    )
    .unwrap();
    quiet.assert_done();
    assert_eq!(s, RevokeSummary::default());
    assert_eq!(saves.count, 0);
    assert_eq!(
        due_items([&t], date!(2026 - 12 - 05)).revoke,
        Vec::<Id>::new()
    );

    // After: revoked with the id recorded at the previous rotation.
    assert_eq!(due_items([&t], date!(2026 - 12 - 06)).revoke, vec![t.id]);
    let http = MockHttp::new();
    http.expect(Method::Delete, &format!("{SA_LIST}/svc_old"), 200, "{}");
    let mut saves = Saves::ok();
    let s = revoke_due(
        &mut t,
        Some(&admin),
        &http,
        datetime!(2026-12-06 9:00 UTC),
        &mut saves.f(),
    )
    .unwrap();
    http.assert_done();
    assert_eq!(s.revoked, 1);
    assert_eq!(saves.count, 1);
    assert!(!history(&t)[0].has_value);
}

#[test]
fn first_rotation_without_old_id_is_manual() {
    let (mut t, admin) = openai(0);
    set_policy(&mut t, |p| p.key_id = None);
    let http = MockHttp::new();
    http.expect(Method::Post, SA_LIST, 200, &sa_body("svc_new", NEW))
        .expect(Method::Get, "https://api.openai.com/v1/models", 200, "{}");
    let r = rotate(&mut t, Some(&admin), &http, NOW, None, &mut Saves::ok().f()).unwrap();
    http.assert_done();
    assert_eq!(r.old, OldKey::Manual);
    assert_eq!(Policy::read(&t).unwrap().status, Status::ManualRevoke);
    let idx = history(&t)[0].index;
    confirm_manual_revoke(&mut t, idx);
    assert_eq!(Policy::read(&t).unwrap().status, Status::Ok);
    assert!(!history(&t)[0].has_value);
}

#[test]
fn azure_self_admin_with_propagation_retries() {
    let mut t = target(ProviderKind::Azure, 0);
    t.field_mut("client_id").unwrap().value = FieldValue::Text("app-client".into());
    t.field_mut("secret").unwrap().value = concealed(OLD);
    set_policy(&mut t, |p| {
        p.key_id = Some("old-key-id".into());
        p.params.insert("tenant_id".into(), "tenant-1".into());
        p.params.insert("app_object_id".into(), "obj-1".into());
    });
    let token = "https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token";
    let graph = "https://graph.microsoft.com/v1.0/applications/obj-1";
    let http = MockHttp::new();
    http.expect(Method::Post, token, 200, r#"{"access_token":"FAKE-GRAPH-TOKEN","token_type":"Bearer"}"#)
        .expect(
            Method::Post,
            &format!("{graph}/addPassword"),
            200,
            &format!(r#"{{"keyId":"new-key-id","secretText":"{NEW}","endDateTime":"2027-06-27T00:00:00Z","hint":"FAK"}}"#),
        )
        .expect(Method::Post, token, 401, r#"{"error":"invalid_client"}"#)
        .expect(Method::Post, token, 200, r#"{"access_token":"FAKE-APP-TOKEN"}"#)
        // Revocation of the old secret: a token from the item, now holding
        // the new secret, then removePassword.
        .expect(Method::Post, token, 200, r#"{"access_token":"FAKE-GRAPH-TOKEN-2"}"#)
        .expect(Method::Post, &format!("{graph}/removePassword"), 204, "");
    let r = rotate(&mut t, None, &http, NOW, None, &mut Saves::ok().f()).unwrap();
    http.assert_done();
    assert_eq!(r.old, OldKey::Revoked);
    assert_eq!(r.expires_on, Some(date!(2027 - 06 - 27)));
    assert_eq!(http.pauses(), vec![5_000]);
    let seen = http.seen();
    assert!(seen[0].body.contains("grant_type=client_credentials"));
    assert!(seen[0].body.contains(&format!("client_secret={OLD}")));
    assert!(
        seen[1]
            .body
            .contains("\"endDateTime\":\"2027-03-29T00:00:00Z\""),
        "{}",
        seen[1].body
    );
    assert!(seen[3].body.contains(&format!("client_secret={NEW}")));
    assert!(seen[4].body.contains(&format!("client_secret={NEW}")));
    assert_eq!(seen[5].body, r#"{"keyId":"old-key-id"}"#);
    match &t.field("secret").unwrap().value {
        FieldValue::Concealed(v) => assert_eq!(v.as_str(), NEW),
        other => panic!("{other:?}"),
    }
    assert!(
        matches!(t.field("expires_on").unwrap().value, FieldValue::Date(d) if d == date!(2027 - 06 - 27))
    );
}

#[test]
fn azure_verify_gives_up() {
    let mut t = target(ProviderKind::Azure, 0);
    t.field_mut("client_id").unwrap().value = FieldValue::Text("app-client".into());
    t.field_mut("secret").unwrap().value = concealed(OLD);
    set_policy(&mut t, |p| {
        p.params.insert("tenant_id".into(), "tenant-1".into());
        p.params.insert("app_object_id".into(), "obj-1".into());
    });
    let token = "https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token";
    let graph = "https://graph.microsoft.com/v1.0/applications/obj-1";
    let http = MockHttp::new();
    http.expect(Method::Post, token, 200, r#"{"access_token":"T"}"#)
        .expect(
            Method::Post,
            &format!("{graph}/addPassword"),
            200,
            &format!(r#"{{"keyId":"new-key-id","secretText":"{NEW}"}}"#),
        );
    for _ in 0..6 {
        http.expect(Method::Post, token, 401, "{}");
    }
    http.expect(Method::Post, token, 200, r#"{"access_token":"T2"}"#)
        .expect(Method::Post, &format!("{graph}/removePassword"), 204, "");
    let err = rotate(&mut t, None, &http, NOW, None, &mut Saves::ok().f()).unwrap_err();
    http.assert_done();
    assert_eq!(err, RotationError::VerifyFailed);
    assert_eq!(http.pauses().len(), 5);
}

#[test]
fn github_app_mints_and_revokes_old_token() {
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::{KeyPair, KeySize};
    use data_encoding::BASE64;
    let key = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        BASE64.encode(key.as_der().unwrap().as_ref())
    );
    let mut t = target(ProviderKind::GithubApp, 0);
    let admin = admin_item(&[
        ("client_id", FieldValue::Text("987".into())),
        ("secret", concealed(&pem)),
    ]);
    set_policy(&mut t, |p| {
        p.admin = Some(admin.id);
        p.params.insert("installation_id".into(), "4242".into());
    });
    let http = MockHttp::new();
    http.expect(
        Method::Post,
        "https://api.github.com/app/installations/4242/access_tokens",
        201,
        &format!(r#"{{"token":"{NEW}","expires_at":"2026-11-29T11:00:00Z"}}"#),
    )
    .expect(
        Method::Get,
        "https://api.github.com/installation/repositories",
        200,
        "{}",
    )
    .expect(
        Method::Delete,
        "https://api.github.com/installation/token",
        204,
        "",
    );
    let r = rotate(&mut t, Some(&admin), &http, NOW, None, &mut Saves::ok().f()).unwrap();
    http.assert_done();
    assert_eq!(r.old, OldKey::Revoked);
    let seen = http.seen();
    assert!(
        seen[0]
            .header("authorization")
            .unwrap()
            .starts_with("Bearer ey")
    );
    assert_eq!(seen[0].header("user-agent"), Some("cleon-rotation"));
    assert_eq!(
        seen[2].header("authorization"),
        Some(&*format!("Bearer {OLD}"))
    );
    assert_eq!(r.expires_on, Some(date!(2026 - 11 - 29)));
}

#[test]
fn github_pat_is_assisted() {
    let mut t = target(ProviderKind::GithubPat, 0);
    let http = MockHttp::new();
    let err = rotate(&mut t, None, &http, NOW, None, &mut Saves::ok().f()).unwrap_err();
    assert_eq!(err, RotationError::NeedsValue);
    let err = rotate(
        &mut t,
        None,
        &http,
        NOW,
        Some(Zeroizing::new(OLD.into())),
        &mut Saves::ok().f(),
    )
    .unwrap_err();
    assert_eq!(err, RotationError::Param("new_value"));
    http.assert_done();

    http.expect_response(
        Method::Get,
        "https://api.github.com/user",
        HttpResponse::new(200, b"{}").with_header(
            "github-authentication-token-expiration",
            "2027-02-27 00:00:00 UTC",
        ),
    );
    let r = rotate(
        &mut t,
        None,
        &http,
        NOW,
        Some(Zeroizing::new(format!(" {NEW}\n"))),
        &mut Saves::ok().f(),
    )
    .unwrap();
    http.assert_done();
    assert_eq!(key_of(&t), NEW);
    assert_eq!(r.expires_on, Some(date!(2027 - 02 - 27)));
    assert_eq!(r.old, OldKey::Manual);
    assert_eq!(Policy::read(&t).unwrap().status, Status::ManualRevoke);
}

#[test]
fn stripe_accepts_403_refuses_401_without_rollback() {
    let mut t = target(ProviderKind::Stripe, 7);
    let http = MockHttp::new();
    http.expect(Method::Get, "https://api.stripe.com/v1/balance", 401, "{}");
    let err = rotate(
        &mut t,
        None,
        &http,
        NOW,
        Some(Zeroizing::new(NEW.into())),
        &mut Saves::ok().f(),
    )
    .unwrap_err();
    http.assert_done();
    assert_eq!(err, RotationError::VerifyFailed);
    assert_eq!(key_of(&t), OLD);

    http.expect(Method::Get, "https://api.stripe.com/v1/balance", 403, "{}");
    let r = rotate(
        &mut t,
        None,
        &http,
        NOW,
        Some(Zeroizing::new(NEW.into())),
        &mut Saves::ok().f(),
    )
    .unwrap();
    http.assert_done();
    assert_eq!(r.old, OldKey::Deferred(date!(2026 - 12 - 06)));
    assert_eq!(key_of(&t), NEW);
    // After the grace period the old key is left to the user.
    let quiet = MockHttp::new();
    let s = revoke_due(
        &mut t,
        None,
        &quiet,
        datetime!(2026-12-07 0:00 UTC),
        &mut Saves::ok().f(),
    )
    .unwrap();
    quiet.assert_done();
    assert_eq!(s.manual, 1);
}

#[test]
fn manual_with_and_without_verify_url() {
    let mut t = target(ProviderKind::Manual, 7);
    let quiet = MockHttp::new();
    rotate(
        &mut t,
        None,
        &quiet,
        NOW,
        Some(Zeroizing::new(NEW.into())),
        &mut Saves::ok().f(),
    )
    .unwrap();
    quiet.assert_done();

    set_policy(&mut t, |p| {
        p.params
            .insert("verify_url".into(), "http://insecure.test/me".into());
    });
    let err = rotate(
        &mut t,
        None,
        &quiet,
        NOW,
        Some(Zeroizing::new("FAKE-THIRD".into())),
        &mut Saves::ok().f(),
    )
    .unwrap_err();
    assert_eq!(err, RotationError::Param("verify_url"));
    set_policy(&mut t, |p| {
        p.params
            .insert("verify_url".into(), "https://api.example.test/me".into());
    });
    let http = MockHttp::new();
    http.expect(Method::Get, "https://api.example.test/me", 200, "{}");
    rotate(
        &mut t,
        None,
        &http,
        NOW,
        Some(Zeroizing::new("FAKE-THIRD".into())),
        &mut Saves::ok().f(),
    )
    .unwrap();
    http.assert_done();
    assert_eq!(history(&t).len(), 2);
}

#[test]
fn transport_and_config_errors() {
    let (mut t, admin) = openai(7);
    let http = MockHttp::new();
    http.expect_error(Method::Post, SA_LIST, HttpError::Offline);
    let err = rotate(&mut t, Some(&admin), &http, NOW, None, &mut Saves::ok().f()).unwrap_err();
    assert_eq!(err.code(), "issue_unreachable");
    assert_eq!(key_of(&t), OLD);

    assert_eq!(
        rotate(&mut t, None, &http, NOW, None, &mut Saves::ok().f()).unwrap_err(),
        RotationError::AdminMissing
    );
    assert_eq!(
        rotate(
            &mut t,
            Some(&admin),
            &http,
            NOW,
            Some(Zeroizing::new(NEW.into())),
            &mut Saves::ok().f()
        )
        .unwrap_err(),
        RotationError::ValueNotExpected
    );
    set_policy(&mut t, |p| {
        p.params.insert("project_id".into(), "../evil".into());
    });
    assert_eq!(
        rotate(&mut t, Some(&admin), &http, NOW, None, &mut Saves::ok().f())
            .unwrap_err()
            .code(),
        "param_project_id"
    );
    let mut plain = new_item(ItemType::ApiCredential, Id([1; 16]), "x");
    assert_eq!(
        rotate(&mut plain, None, &http, NOW, None, &mut Saves::ok().f()).unwrap_err(),
        RotationError::NoPolicy
    );
    let bad_admin = admin_item(&[]);
    set_policy(&mut t, |p| {
        p.params.insert("project_id".into(), "proj_1".into());
    });
    let quiet = MockHttp::new();
    assert_eq!(
        rotate(
            &mut t,
            Some(&bad_admin),
            &quiet,
            NOW,
            None,
            &mut Saves::ok().f()
        )
        .unwrap_err(),
        RotationError::AdminField("key")
    );
}

#[test]
fn due_and_reminders() {
    let (mut t, _) = openai(7);
    // Created on 2026-01-01, every 90 days: due since 2026-04-01.
    assert_eq!(due_items([&t], date!(2026 - 11 - 29)).rotate, vec![t.id]);
    let s = state(&t, date!(2026 - 03 - 20)).unwrap();
    assert!(s.soon && !s.due);
    let mut pat = target(ProviderKind::GithubPat, 7);
    pat.field_mut("expires_on").unwrap().value = FieldValue::Date(date!(2026 - 12 - 10));
    let mut plain = new_item(ItemType::ApiCredential, Id([1; 16]), "Plain");
    plain.field_mut("expires_on").unwrap().value = FieldValue::Date(date!(2027 - 06 - 01));
    let login = new_item(ItemType::Login, Id([1; 16]), "Login");
    let today = date!(2026 - 11 - 29);
    let due = due_items([&t, &pat, &plain, &login], today);
    assert_eq!(due.assisted, vec![pat.id]);

    let r = reminders([&t, &pat, &plain, &login], today, 60);
    assert_eq!(r.len(), 3, "{r:?}");
    let exp = r
        .iter()
        .find(|x| x.item_id == pat.id && x.kind == ReminderKind::Expiry)
        .unwrap();
    assert_eq!(exp.on, date!(2026 - 12 - 10));
    assert_eq!(
        exp.notify_on, today,
        "14 days before is already past: notify today"
    );
    assert!(r.iter().all(|x| x.item_id != plain.id));
    t.archived = true;
    assert!(reminders([&t], today, 60).is_empty());
}
