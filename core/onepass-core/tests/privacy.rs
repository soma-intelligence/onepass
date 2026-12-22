//! The privacy suite (spec 2026-12-04, OP-19): vault addresses, the privacy key and sealing,
//! breach answers, the broker pack, deadlines, letters, the request tracker as a hidden item,
//! and the over-sharing store.

mod common;

use aws_lc_rs::digest::{SHA256, digest};
use common::*;
use data_encoding::{BASE64, HEXLOWER};
use onepass_core::fill_plan::context::FieldRole;
use onepass_core::fill_plan::intent::Intent;
use onepass_core::model::{
    FieldValue, ItemType, ItemUrl, LoginMethod, MatchRule, Provider, new_item,
};
use onepass_core::privacy::breaches::{CheckAnswer, Severity, parse_answer, report};
use onepass_core::privacy::brokers::{self, Category, Method, Region};
use onepass_core::privacy::deadlines::{
    DeadlineKind, Law, add_business_days, add_months, overdue, schedule,
};
use onepass_core::privacy::emails::{normalize, vault_emails};
use onepass_core::privacy::key::{PrivacyKey, mandate_message, open_sealed, seal_to};
use onepass_core::privacy::letters::{LetterInput, Template, mailto, render};
use onepass_core::privacy::oversharing::Sensitivity;
use onepass_core::privacy::requests::{Channel, Mode, PrivacyRequest, Status};
use onepass_core::repo::privacy::privacy_item_id;
use serde_json::json;
use time::macros::date;

const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn with_url(mut item: Item, url: &str) -> Item {
    item.urls = vec![ItemUrl {
        label: String::new(),
        url: url.into(),
        rule: MatchRule::Domain,
        primary: true,
    }];
    item
}

fn email_login(vault: Id, user: &str, email: &str, url: &str) -> Item {
    let mut item = with_url(login(vault, user, T0), url);
    if let Some(f) = item.field_mut("email") {
        f.value = FieldValue::Email(email.into());
    }
    item
}

// ------------------------------------------------------------------ emails

#[test]
fn normalize_keeps_plain_addresses_only() {
    assert_eq!(
        normalize("  Ann@Example.COM ").as_deref(),
        Some("ann@example.com")
    );
    for bad in [
        "",
        "ann",
        "ann@",
        "@example.com",
        "ann@example",
        "a b@example.com",
        "ann@@example.com",
        "<ann@example.com>",
        "ann@-example.com",
    ] {
        assert_eq!(normalize(bad), None, "{bad}");
    }
}

#[test]
fn vault_emails_are_distinct_counted_and_skip_trash_and_hidden() {
    let v = Id::new();
    let a = email_login(v, "ann@example.com", "Ann@Example.com", "https://a.com");
    let b = email_login(v, "annie", "ann@example.com", "https://b.com");
    let mut trashed = email_login(v, "gone@example.com", "gone@example.com", "https://c.com");
    trashed.trashed_at = Some(at(T0));
    let mut relay = login(v, "x", T0);
    relay.login_methods.push(LoginMethod::Provider {
        provider: Provider::Apple,
        account: Id::new(),
        relay_email: Some("abc123@privaterelay.appleid.com".into()),
    });
    let mut hidden = email_login(v, "h@example.com", "h@example.com", "https://d.com");
    hidden.tags.push(onepass_core::model::PRIVACY_TAG.into());
    let mut identity = new_item(ItemType::Identity, v, "Me");
    identity.field_mut("email").unwrap().value = FieldValue::Email("me@perso.fr".into());
    let out = vault_emails(&[a, b, trashed, relay, hidden, identity]);
    let list: Vec<(&str, u32, bool)> = out
        .iter()
        .map(|e| (e.address.as_str(), e.items, e.relay))
        .collect();
    assert_eq!(
        list,
        vec![
            ("ann@example.com", 2, false),
            ("abc123@privaterelay.appleid.com", 1, true),
            ("me@perso.fr", 1, false),
        ]
    );
}

// --------------------------------------------------------------------- key

#[test]
fn privacy_key_is_the_same_on_every_device_and_differs_per_account() {
    let (mut a, sk) = Device::create();
    let k1 = a.repo().privacy_key().unwrap().public_key();
    a.lock();
    a.unlock(&sk);
    assert_eq!(a.repo().privacy_key().unwrap().public_key(), k1);
    let (mut b, _) = Device::create();
    assert_ne!(b.repo().privacy_key().unwrap().public_key(), k1);
}

#[test]
fn signed_request_verifies_with_the_public_key() {
    let seed: [u8; 32] = HEXLOWER
        .decode(SEED.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let key = PrivacyKey::from_seed(&seed).unwrap();
    assert_eq!(HEXLOWER.encode(&key.public_key()), PUBLIC);
    let h = key
        .sign_request("POST", "/v1/emails/check", b"{}", 1_800_000_000, [7u8; 16])
        .unwrap();
    assert!(h.content_digest.starts_with("sha-256=:"));
    assert!(h.signature_input.contains("created=1800000000"));
    let base = onepass_mailbox_proto::signature_base(
        "POST",
        "/v1/emails/check",
        &h.content_digest,
        &onepass_mailbox_proto::SignatureParams {
            created: 1_800_000_000,
            nonce: [7u8; 16],
            keyid: key.key_id(),
        },
    )
    .unwrap();
    let sig_b64 = h
        .signature
        .strip_prefix("sig1=:")
        .unwrap()
        .strip_suffix(':')
        .unwrap();
    let sig = BASE64.decode(sig_b64.as_bytes()).unwrap();
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key.public_key())
        .verify(&base, &sig)
        .unwrap();
    assert_eq!(h.privacy_key.len(), 43);
}

/// The service's seal secret of the shared vector: ML-KEM-1024 from the seed `07 * 64`
/// (FIPS 203 `d || z`), then the X25519 key `09 * 32`. Never a real key.
fn vector_service_secret() -> Vec<u8> {
    let pair = libcrux_ml_kem::mlkem1024::generate_key_pair([7u8; 64]);
    let mut secret = pair.private_key().as_slice().to_vec();
    secret.extend_from_slice(&[9u8; 32]);
    secret
}

fn seal_public(secret: &[u8]) -> Vec<u8> {
    onepass_core::crypto::HybridKemSecret::from_bytes(secret)
        .unwrap()
        .public()
        .unwrap()
        .to_bytes()
}

/// `mailbox/supabase/functions/privacy/testdata/seal-v2.json`: a blob sealed here that the
/// service's own code (crypto_test.ts) must open.
fn seal_vector_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../mailbox/supabase/functions/privacy/testdata/seal-v2.json")
}

#[test]
fn sealed_profile_opens_with_the_service_key_only() {
    let service = vector_service_secret();
    let public = seal_public(&service);
    assert_eq!(public.len(), onepass_core::privacy::key::SEAL_PUBLIC_LEN);
    let blob = seal_to(&public, b"{\"full_name\":\"Ann\"}").unwrap();
    assert_eq!(blob[0], 2);
    assert!(!String::from_utf8_lossy(&blob).contains("Ann"));
    assert_eq!(
        &open_sealed(&service, &blob).unwrap()[..],
        b"{\"full_name\":\"Ann\"}"
    );
    let other = onepass_core::crypto::HybridKemSecret::generate()
        .unwrap()
        .to_bytes();
    assert!(open_sealed(&other, &blob).is_err());
    // Any changed byte fails: version, ML-KEM ciphertext, ephemeral key, nonce, body.
    for at in [0, 1, 1568, 1569 + 31, 1601, blob.len() - 1] {
        let mut tampered = blob.clone();
        tampered[at] ^= 1;
        assert!(open_sealed(&service, &tampered).is_err(), "byte {at}");
    }
    // The X25519 half alone (a 32-byte key, the old format) is refused.
    assert!(seal_to(&public[1568..], b"x").is_err());
    // Two seals of the same text differ (encapsulation, ephemeral key, nonce).
    assert_ne!(
        seal_to(&public, b"x").unwrap(),
        seal_to(&public, b"x").unwrap()
    );
}

#[test]
fn seal_vector_opens() {
    let service = vector_service_secret();
    let path = seal_vector_path();
    if std::env::var_os("ONEPASS_WRITE_SEAL_VECTOR").is_some() {
        let blob = seal_to(&seal_public(&service), b"{\"full_name\":\"Ann\"}").unwrap();
        let v = json!({
            "secret": BASE64.encode(&service),
            "public": BASE64.encode(&seal_public(&service)),
            "blob": BASE64.encode(&blob),
            "plaintext": "{\"full_name\":\"Ann\"}",
        });
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let Ok(text) = std::fs::read_to_string(&path) else {
        // Away from the source tree (the Android emulator run): the vector is not there.
        return;
    };
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let b = |k: &str| BASE64.decode(v[k].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(b("secret"), service);
    assert_eq!(b("public"), seal_public(&service));
    assert_eq!(
        &open_sealed(&service, &b("blob")).unwrap()[..],
        v["plaintext"].as_str().unwrap().as_bytes()
    );
}

#[test]
fn mandate_message_binds_text_dates_profile_and_brokers() {
    let m = mandate_message(
        "text",
        "2026-12-04",
        "2027-12-03",
        b"sealed",
        &["a".into(), "b".into()],
    );
    let s = String::from_utf8(m.clone()).unwrap();
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines[0], "cleon-privacy-mandate-v1");
    assert_eq!(lines[1], HEXLOWER.encode(digest(&SHA256, b"text").as_ref()));
    assert_eq!(lines[2..4], ["2026-12-04", "2027-12-03"]);
    assert_eq!(lines[5], HEXLOWER.encode(digest(&SHA256, b"a\nb").as_ref()));
    assert_ne!(
        m,
        mandate_message("text", "2026-12-04", "2027-12-03", b"sealed", &["a".into()])
    );
}

// ---------------------------------------------------------------- breaches

#[test]
fn breach_answer_parses_and_report_matches_the_site_items() {
    let v = Id::new();
    let shop = email_login(
        v,
        "ann",
        "ann@example.com",
        "https://www.shop.example.co.uk/login",
    );
    let other = email_login(v, "ann", "ann@example.com", "https://other.com");
    let answer = json!({
        "status": "ok", "checked_at": 1_800_000_000,
        "breaches": [
            {"name": "Spammy", "title": "Spammy", "domain": "", "added_date": "2026-01-01",
             "data_classes": ["Email addresses"], "is_spam_list": true},
            {"name": "Shop", "title": "Shop", "domain": "shop.example.co.uk",
             "breach_date": "2025-03-01", "added_date": "2025-04-01", "pwn_count": 1000,
             "data_classes": ["Email addresses", "Passwords"], "is_verified": true},
            {"name": "Cards", "domain": "cards.com", "added_date": "2025-05-01",
             "data_classes": ["Credit cards"]}
        ]
    });
    let CheckAnswer::Ok {
        checked_at,
        breaches,
    } = parse_answer(answer.to_string().as_bytes()).unwrap()
    else {
        panic!("not ok");
    };
    assert_eq!(checked_at, 1_800_000_000);
    let r = report(&breaches, &[shop.clone(), other]);
    let names: Vec<(&str, Severity)> = r
        .iter()
        .map(|f| (f.breach.name.as_str(), f.severity))
        .collect();
    assert_eq!(
        names,
        vec![
            ("Shop", Severity::High),
            ("Cards", Severity::Medium),
            ("Spammy", Severity::Low)
        ]
    );
    assert!(r[0].change_password);
    assert_eq!(r[0].items, vec![(shop.vault_id, shop.id)]);
    assert!(r[1].items.is_empty());
}

#[test]
fn breach_answer_pending_and_garbage() {
    assert_eq!(
        parse_answer(br#"{"status":"pending","retry_after":0}"#).unwrap(),
        CheckAnswer::Pending { retry_after: 1 }
    );
    assert!(parse_answer(b"nope").is_err());
    assert!(parse_answer(br#"{"status":"weird"}"#).is_err());
}

// ------------------------------------------------------------------ brokers

fn pack_json(version: u64, brokers: serde_json::Value) -> Vec<u8> {
    json!({"format": 1, "version": version, "brokers": brokers})
        .to_string()
        .into_bytes()
}

fn good_broker(id: &str) -> serde_json::Value {
    json!({"id": id, "name": "Acme Data", "domain": "acme.com", "regions": ["US"],
           "category": "people_search", "method": "email_and_form", "email": "privacy@acme.com",
           "url": "https://acme.com/optout", "laws": ["CCPA"], "drop": true,
           "email_is_registry_contact": true})
}

#[test]
fn broker_pack_skips_bad_brokers_and_keeps_good_ones() {
    let pack = pack_json(
        7,
        json!([
            good_broker("acme-com"),
            good_broker("acme-com"),
            {"id": "BAD ID", "name": "x", "regions": ["US"], "category": "other", "method": "email", "email": "a@b.com"},
            {"id": "http-only", "name": "x", "regions": ["US"], "category": "other", "method": "web_form", "url": "http://x.com"},
            {"id": "no-channel", "name": "x", "regions": ["US"], "category": "other", "method": "email"},
            {"id": "eu-co", "name": "EU Co", "regions": ["EU", "UK"], "category": "marketing", "method": "email", "email": "dpo@eu.co"},
            {"id": "postal", "name": "Postal Only", "regions": ["EU"], "category": "risk", "method": "mail"}
        ]),
    );
    let p = brokers::parse(&pack).unwrap();
    assert_eq!(p.version, 7);
    let ids: Vec<&str> = p.brokers.iter().map(|b| b.id.as_str()).collect();
    assert_eq!(ids, ["acme-com", "eu-co", "postal"]);
    let acme = &p.brokers[0];
    assert_eq!(acme.category, Category::PeopleSearch);
    assert_eq!(acme.method, Method::EmailAndForm);
    assert!(acme.drop && acme.email_is_registry_contact);
    let eu: Vec<&str> = brokers::for_region(&p, Region::Eu)
        .iter()
        .map(|b| b.id.as_str())
        .collect();
    assert_eq!(eu, ["eu-co", "postal"]);
    assert!(brokers::parse(br#"{"format":2,"version":1,"brokers":[]}"#).is_err());
    assert!(brokers::parse(br#"{"format":1,"brokers":[]}"#).is_err());
}

#[test]
fn signed_broker_pack_verifies_and_refuses_tampering() {
    let key = onepass_core::crypto::sign::HybridSigningKey::generate().unwrap();
    let public = key.verifying_key().unwrap().to_raw();
    let pack = pack_json(2026120401, json!([good_broker("acme-com")]));
    let manifest = json!({
        "format": 1, "version": 2026120401,
        "pack": {"file": "cleon-brokers-2026120401.json", "size": pack.len(),
                 "sha256": HEXLOWER.encode(digest(&SHA256, &pack).as_ref())}
    })
    .to_string()
    .into_bytes();
    let sig =
        onepass_core::crypto::sign::sign_pack_manifest(&key, brokers::MANIFEST_DOMAIN, &manifest)
            .unwrap();
    let ok = brokers::verify_signed(&manifest, sig.as_bytes(), &pack, &public).unwrap();
    assert_eq!(ok.brokers.len(), 1);
    let mut other = pack.clone();
    other.push(b' ');
    assert!(matches!(
        brokers::verify_signed(&manifest, sig.as_bytes(), &other, &public),
        Err(Error::Integrity(IntegrityError::ManifestItemMismatch))
    ));
    let mut bad_manifest = manifest.clone();
    bad_manifest[5] ^= 1;
    assert!(matches!(
        brokers::verify_signed(&bad_manifest, sig.as_bytes(), &pack, &public),
        Err(Error::Integrity(IntegrityError::Signature))
    ));
}

#[test]
fn bundled_broker_pack_parses_and_has_no_noncommercial_rows() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../apple/PrivacyPack/cleon-brokers.json");
    let Ok(bytes) = std::fs::read(path) else {
        return; // Built by scripts/broker_pack.py; absent on a core-only checkout.
    };
    let p = brokers::parse(&bytes).unwrap();
    assert!(p.brokers.len() > 500, "{}", p.brokers.len());
    let text = String::from_utf8(bytes).unwrap();
    assert!(!text.contains("Big-Ass-Data-Broker"));
    assert!(!text.contains("source_license"));
}

// ---------------------------------------------------------------- deadlines

#[test]
fn deadlines_follow_each_law() {
    assert_eq!(add_months(date!(2026 - 01 - 31), 1), date!(2026 - 02 - 28));
    assert_eq!(add_months(date!(2026 - 11 - 30), 3), date!(2027 - 02 - 28));
    assert_eq!(add_months(date!(2027 - 12 - 15), 1), date!(2028 - 01 - 15));
    // Friday + 1 business day = Monday.
    assert_eq!(
        add_business_days(date!(2026 - 12 - 04), 1),
        date!(2026 - 12 - 07)
    );
    assert_eq!(
        add_business_days(date!(2026 - 12 - 04), 15),
        date!(2026 - 12 - 25)
    );
    let gdpr = schedule(Law::Gdpr, date!(2026 - 12 - 04));
    assert_eq!(
        gdpr.iter().map(|d| (d.kind, d.due)).collect::<Vec<_>>(),
        vec![
            (DeadlineKind::ReplyDue, date!(2027 - 01 - 04)),
            (DeadlineKind::OuterLimit, date!(2027 - 03 - 04)),
        ]
    );
    let ccpa = schedule(Law::Ccpa, date!(2026 - 12 - 04));
    assert_eq!(
        ccpa.iter().map(|d| (d.kind, d.due)).collect::<Vec<_>>(),
        vec![
            (DeadlineKind::OptOutDue, date!(2026 - 12 - 25)),
            (DeadlineKind::ReplyDue, date!(2027 - 01 - 18)),
            (DeadlineKind::OuterLimit, date!(2027 - 03 - 04)),
        ]
    );
    assert_eq!(
        schedule(Law::Iowa, date!(2026 - 12 - 04))[0].due,
        date!(2027 - 03 - 04)
    );
    assert!(!overdue(
        Law::Gdpr,
        date!(2026 - 12 - 04),
        date!(2027 - 01 - 04)
    ));
    assert!(overdue(
        Law::Gdpr,
        date!(2026 - 12 - 04),
        date!(2027 - 01 - 05)
    ));
    assert_eq!(Law::from_id(Law::UsState.id()), Some(Law::UsState));
}

// ------------------------------------------------------------------ letters

fn input() -> LetterInput {
    LetterInput {
        full_name: "Ann {Doe}".into(),
        email: "Ann@Example.com".into(),
        identifiers: vec!["client 42".into(), "  ".into()],
        contact: String::new(),
        date: date!(2026 - 12 - 04),
        authority: String::new(),
        first_sent: None,
    }
}

#[test]
fn letters_render_every_template_without_placeholders_or_em_dash() {
    for t in [
        Template::GdprFr,
        Template::GdprEn,
        Template::CcpaEn,
        Template::CcpaFr,
        Template::FollowupGdprFr,
        Template::FollowupGdprEn,
        Template::FollowupCcpaEn,
    ] {
        let mut i = input();
        i.first_sent = Some(date!(2026 - 11 - 01));
        let l = render(t, &i).unwrap();
        assert!(!l.subject.is_empty(), "{t:?}");
        for text in [&l.subject, &l.body] {
            assert!(!text.contains('{') && !text.contains('}'), "{t:?}");
            assert!(!text.contains('\u{2014}'), "{t:?} has an em dash");
        }
        assert!(l.body.contains("Ann Doe"), "{t:?}");
        assert!(l.body.contains("ann@example.com"), "{t:?}");
        assert_eq!(Template::from_id(t.id()), Some(t));
    }
    let fr = render(Template::GdprFr, &input()).unwrap();
    assert!(fr.subject.starts_with("Demande d'effacement"));
    assert!(fr.body.contains("ann@example.com, client 42"));
    assert!(fr.body.contains("saisir la CNIL"));
    assert!(fr.body.contains("Date : 4 décembre 2026"));
    let en = render(Template::GdprEn, &input()).unwrap();
    assert!(en.body.contains("Date: 4 December 2026"));
    let ccpa = render(Template::CcpaEn, &input()).unwrap();
    assert!(ccpa.body.contains("email ann@example.com; client 42."));
}

#[test]
fn letters_refuse_missing_data() {
    let mut i = input();
    i.full_name = " ".into();
    assert!(render(Template::GdprFr, &i).is_err());
    let mut i = input();
    i.email = "nope".into();
    assert!(render(Template::GdprEn, &i).is_err());
    assert!(render(Template::FollowupGdprFr, &input()).is_err());
    assert_eq!(Template::CcpaFr.followup_of(), Template::FollowupCcpaEn);
}

#[test]
fn mailto_encodes_subject_and_body() {
    let l = render(Template::GdprEn, &input()).unwrap();
    let url = mailto("Privacy@Acme.com", &l).unwrap();
    assert!(url.starts_with("mailto:privacy@acme.com?subject=Erasure%20request%20%28GDPR"));
    assert!(url.contains("&body=Hello%2C%0D%0A%0D%0AI%20am%20Ann%20Doe."));
    assert!(!url.contains(' ') && !url.contains('\n'));
    assert!(mailto("not an address", &l).is_none());
}

// ----------------------------------------------------------------- tracker

fn request(id: u8, status: Status, at_: i64) -> PrivacyRequest {
    PrivacyRequest {
        id: format!("{id:032x}"),
        target_id: "acme-com".into(),
        target_name: "Acme".into(),
        law: "ccpa".into(),
        channel: Channel::Email,
        to: "privacy@acme.com".into(),
        template: "ccpa_en".into(),
        mode: Mode::SelfSent,
        sent_at: (status != Status::Draft).then_some(at_),
        status,
        status_at: at_,
        follow_ups: 0,
        managed_ref: None,
        note: String::new(),
    }
}

#[test]
fn tracker_lives_in_a_hidden_item_that_syncs_and_is_never_listed() {
    let (mut dev, sk) = Device::create();
    assert!(dev.repo().privacy_tracker().unwrap().requests.is_empty());
    let t = dev
        .repo()
        .save_privacy_request(request(1, Status::Sent, T0), at(T0))
        .unwrap();
    assert_eq!(t.requests.len(), 1);
    dev.repo()
        .save_privacy_request(request(2, Status::Draft, T0 + 5), at(T0 + 5))
        .unwrap();
    let mut done = request(1, Status::Completed, T0 + 10);
    done.note = "confirmed".into();
    let t = dev.repo().save_privacy_request(done, at(T0 + 10)).unwrap();
    assert_eq!(
        t.requests
            .iter()
            .map(|r| (r.id.as_str(), r.status))
            .collect::<Vec<_>>(),
        vec![
            (format!("{:032x}", 1).as_str(), Status::Completed),
            (format!("{:032x}", 2).as_str(), Status::Draft),
        ]
    );
    // Hidden: no listing sees it, but it is a sealed item of the vault.
    assert!(dev.items().is_empty());
    let account_id = dev.repo().account_id();
    let id = privacy_item_id(account_id);
    let v = dev.vault();
    assert!(dev.repo().items(&v).unwrap().iter().all(|i| i.id != id));
    // Survives a lock.
    dev.lock();
    dev.unlock(&sk);
    assert_eq!(dev.repo().privacy_tracker().unwrap().requests.len(), 2);
    dev.repo()
        .delete_privacy_request(&format!("{:032x}", 2), at(T0 + 20))
        .unwrap();
    assert!(matches!(
        dev.repo()
            .delete_privacy_request(&format!("{:032x}", 2), at(T0 + 21)),
        Err(Error::NotFound)
    ));
    assert_eq!(dev.repo().privacy_tracker().unwrap().requests.len(), 1);
}

#[test]
fn tracker_refuses_bad_requests() {
    let (mut dev, _) = Device::create();
    let mut r = request(1, Status::Sent, T0);
    r.id = "short".into();
    assert!(dev.repo().save_privacy_request(r, at(T0)).is_err());
    let mut r = request(1, Status::Sent, T0);
    r.sent_at = None;
    assert!(dev.repo().save_privacy_request(r, at(T0)).is_err());
    let mut r = request(1, Status::Sent, T0);
    r.law = "mars".into();
    assert!(dev.repo().save_privacy_request(r, at(T0)).is_err());
}

#[test]
fn tracker_cap_drops_oldest_closed_first() {
    let mut t = onepass_core::privacy::requests::Tracker::default();
    for i in 0..1001u32 {
        let mut r = request(
            0,
            if i == 0 { Status::Closed } else { Status::Sent },
            T0 + i as i64,
        );
        r.id = format!("{i:032x}");
        t.upsert(r).unwrap();
    }
    assert_eq!(t.requests.len(), 1000);
    assert!(t.requests.iter().all(|r| r.status == Status::Sent));
}

// -------------------------------------------------------------- over-sharing

#[test]
fn oversharing_records_roles_only_for_sites_with_an_account() {
    let (mut dev, _) = Device::create();
    let v = dev.vault();
    let shop = with_url(login(v.id, "ann", T0), "https://shop.com");
    dev.repo().save_item(&v, shop.clone()).unwrap();
    let identity = Id::new();
    let roles = [
        FieldRole::GivenName,
        FieldRole::Bday,
        FieldRole::PassportNumber,
        FieldRole::AddressLine1,
        FieldRole::NewPassword,
        FieldRole::CcNumber,
    ];
    assert!(
        dev.repo()
            .record_shared_fields("www.shop.com", identity, &roles, Intent::Signup, at(T0))
            .unwrap()
    );
    // A site without a login in the vault is not reported.
    dev.repo()
        .record_shared_fields("nologin.com", identity, &roles, Intent::Signup, at(T0))
        .unwrap();
    // Only roles: nothing to record.
    assert!(
        !dev.repo()
            .record_shared_fields("shop.com", identity, &[FieldRole::Otp], Intent::Otp, at(T0))
            .unwrap()
    );
    let r = dev.repo().oversharing_report(at(T0 + 60)).unwrap();
    assert_eq!(r.len(), 1);
    let site = &r[0];
    assert_eq!(site.site, "shop.com");
    assert_eq!(site.accounts, vec![(v.id, shop.id)]);
    assert_eq!(site.filled_by, vec![identity]);
    let flagged: Vec<FieldRole> = site
        .roles
        .iter()
        .filter(|x| x.flagged)
        .map(|x| x.role)
        .collect();
    assert_eq!(flagged.len(), 3); // bday, passport, card on a signup
    assert!(flagged.contains(&FieldRole::CcNumber));
    assert!(site.roles.iter().all(|x| x.role != FieldRole::NewPassword));
    let addr = site
        .roles
        .iter()
        .find(|x| x.role == FieldRole::AddressLine1)
        .unwrap();
    assert_eq!(addr.sensitivity, Sensitivity::Medium);
    assert!(!addr.flagged);

    // A checkout justifies the card; a dismissal silences the birth date.
    dev.repo()
        .record_shared_fields(
            "shop.com",
            identity,
            &[FieldRole::CcNumber],
            Intent::Checkout,
            at(T0 + 5),
        )
        .unwrap();
    dev.repo()
        .dismiss_shared_role("shop.com", FieldRole::Bday)
        .unwrap();
    let r = dev.repo().oversharing_report(at(T0 + 60)).unwrap();
    let flagged: Vec<FieldRole> = r[0]
        .roles
        .iter()
        .filter(|x| x.flagged)
        .map(|x| x.role)
        .collect();
    assert_eq!(flagged, vec![FieldRole::PassportNumber]);

    // Sealed on disk.
    let conn = rusqlite::Connection::open(&dev.path).unwrap();
    let blob: Vec<u8> = conn
        .query_row(
            "SELECT value FROM meta WHERE key LIKE '%shared_fields%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!String::from_utf8_lossy(&blob).contains("shop.com"));

    assert!(dev.repo().forget_shared_site("shop.com").unwrap());
    assert!(
        dev.repo()
            .oversharing_report(at(T0 + 60))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn oversharing_follows_the_history_switch() {
    let (mut dev, _) = Device::create();
    let v = dev.vault();
    dev.repo()
        .save_item(&v, with_url(login(v.id, "ann", T0), "https://shop.com"))
        .unwrap();
    let id = Id::new();
    dev.repo()
        .record_shared_fields("shop.com", id, &[FieldRole::Bday], Intent::Signup, at(T0))
        .unwrap();
    dev.repo().set_autofill_history_enabled(false).unwrap();
    assert!(dev.repo().oversharing_report(at(T0)).unwrap().is_empty());
    assert!(
        !dev.repo()
            .record_shared_fields("shop.com", id, &[FieldRole::Bday], Intent::Signup, at(T0))
            .unwrap()
    );
}
