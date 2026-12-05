//! Organisation SSO (Business E5a): the OIDC ID token verifier against
//! RSA and P-256 keys made here, every claim refused one at a time; the
//! signed SSO configuration, its signer roles and its chain.

mod org_common;

use std::sync::OnceLock;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use data_encoding::BASE64URL_NOPAD;
use onepass_core::org::{
    GOOGLE_ISSUER, MemberState, OIDC_SKEW_SECS, RosterBody, SignedSsoConfig, SsoConfigBody,
    SsoJoin, SsoProvider, accept_sso_config, sign_sso_config, sso_join_nonce, verify_id_token,
};
use onepass_core::{Error, IntegrityError};
use org_common::*;
use serde_json::{Value, json};

const NOW: i64 = 1_800_000_000;
const NONCE: &str = "n-0S6_WzA2Mj";
const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";

fn rsa() -> &'static RsaKeyPair {
    static CELL: OnceLock<RsaKeyPair> = OnceLock::new();
    CELL.get_or_init(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
}

fn ec() -> &'static EcdsaKeyPair {
    static CELL: OnceLock<EcdsaKeyPair> = OnceLock::new();
    CELL.get_or_init(|| EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
}

/// One DER length at `b[*i]`, advancing `i`.
fn der_len(b: &[u8], i: &mut usize) -> usize {
    let first = b[*i];
    *i += 1;
    if first < 0x80 {
        return first as usize;
    }
    let n = (first & 0x7F) as usize;
    let mut len = 0;
    for _ in 0..n {
        len = (len << 8) | b[*i] as usize;
        *i += 1;
    }
    len
}

/// `n` and `e` of a PKCS#1 RSAPublicKey, leading zeros dropped.
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut i = 1;
    der_len(der, &mut i);
    let int = |i: &mut usize| {
        assert_eq!(der[*i], 0x02);
        *i += 1;
        let l = der_len(der, i);
        let mut v = der[*i..*i + l].to_vec();
        *i += l;
        while v.first() == Some(&0) {
            v.remove(0);
        }
        v
    };
    let n = int(&mut i);
    let e = int(&mut i);
    (n, e)
}

fn b64(b: &[u8]) -> String {
    BASE64URL_NOPAD.encode(b)
}

fn jwks() -> Vec<u8> {
    let (n, e) = rsa_components(rsa().public_key().as_ref());
    let pt = ec().public_key().as_ref();
    serde_json::to_vec(&json!({ "keys": [
        { "kty": "RSA", "kid": "r1", "use": "sig", "alg": "RS256", "n": b64(&n), "e": b64(&e) },
        { "kty": "EC", "kid": "e1", "crv": "P-256", "x": b64(&pt[1..33]), "y": b64(&pt[33..65]) },
        { "kty": "RSA", "kid": "enc", "use": "enc", "n": b64(&n), "e": b64(&e) },
    ]}))
    .unwrap()
}

#[derive(Clone, Copy)]
enum Key {
    Rsa,
    Ec,
}

fn sign(header: &Value, claims: &Value, key: Key) -> String {
    let input = format!(
        "{}.{}",
        b64(&serde_json::to_vec(header).unwrap()),
        b64(&serde_json::to_vec(claims).unwrap())
    );
    let sig = match key {
        Key::Rsa => {
            let mut s = vec![0; rsa().public_modulus_len()];
            rsa()
                .sign(
                    &RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    input.as_bytes(),
                    &mut s,
                )
                .unwrap();
            s
        }
        Key::Ec => ec()
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec(),
    };
    format!("{input}.{}", b64(&sig))
}

fn config(provider: SsoProvider) -> SsoConfigBody {
    let issuer = match &provider {
        SsoProvider::Google => GOOGLE_ISSUER.to_string(),
        SsoProvider::Entra { tenant } => format!("https://login.microsoftonline.com/{tenant}/v2.0"),
        _ => "https://acme.okta.com".to_string(),
    };
    SsoConfigBody {
        format: 1,
        org_id: STD_ORG,
        seq: 1,
        prev_hash: [0; 32],
        provider,
        issuer,
        client_id: "client-1".into(),
        domains: vec!["acme.com".into()],
        join: SsoJoin::Required,
        session_hours: 12,
        issued_at: NOW,
    }
}

fn okta_claims() -> Value {
    json!({
        "iss": "https://acme.okta.com", "aud": "client-1", "sub": "00u1",
        "exp": NOW + 600, "iat": NOW - 10, "nonce": NONCE,
        "email": "Alice@acme.com", "email_verified": true,
    })
}

fn rs_header() -> Value {
    json!({ "alg": "RS256", "kid": "r1", "typ": "JWT" })
}

fn check(
    token: &str,
    c: &SsoConfigBody,
) -> onepass_core::Result<onepass_core::org::VerifiedIdentity> {
    verify_id_token(token, &jwks(), c, NONCE, NOW)
}

fn refused(token: &str, c: &SsoConfigBody, what: &str) {
    match check(token, c) {
        Err(Error::Integrity(IntegrityError::OrgSsoToken)) => {}
        other => panic!("{what}: expected OrgSsoToken, got {other:?}"),
    }
}

/// `okta_claims` with `f` applied, signed by RSA.
fn okta_with(f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
    let mut c = okta_claims();
    f(c.as_object_mut().unwrap());
    sign(&rs_header(), &c, Key::Rsa)
}

#[test]
fn okta_rs256_and_es256_accepted() {
    let c = config(SsoProvider::Okta);
    let id = check(&sign(&rs_header(), &okta_claims(), Key::Rsa), &c).unwrap();
    assert_eq!(id.subject, "00u1");
    assert_eq!(id.email, "alice@acme.com");
    assert_eq!(id.issuer, "https://acme.okta.com");
    let h = json!({ "alg": "ES256", "kid": "e1" });
    assert!(check(&sign(&h, &okta_claims(), Key::Ec), &c).is_ok());
    // email_verified as the string some IdPs send.
    assert!(
        check(
            &okta_with(|m| {
                m.insert("email_verified".into(), json!("true"));
            }),
            &c
        )
        .is_ok()
    );
    // Several audiences with azp ours.
    let t = okta_with(|m| {
        m.insert("aud".into(), json!(["client-1", "other"]));
        m.insert("azp".into(), json!("client-1"));
    });
    assert!(check(&t, &c).is_ok());
}

type ClaimEdit = Box<dyn Fn(&mut serde_json::Map<String, Value>)>;

#[test]
fn every_claim_refused_one_at_a_time() {
    let c = config(SsoProvider::Okta);
    let cases: Vec<(&str, ClaimEdit)> = vec![
        (
            "issuer",
            Box::new(|m| {
                m.insert("iss".into(), json!("https://evil.okta.com"));
            }),
        ),
        (
            "issuer missing",
            Box::new(|m| {
                m.remove("iss");
            }),
        ),
        (
            "audience",
            Box::new(|m| {
                m.insert("aud".into(), json!("client-2"));
            }),
        ),
        (
            "audiences without azp",
            Box::new(|m| {
                m.insert("aud".into(), json!(["client-1", "x"]));
            }),
        ),
        (
            "azp other",
            Box::new(|m| {
                m.insert("azp".into(), json!("x"));
            }),
        ),
        (
            "expired",
            Box::new(|m| {
                m.insert("exp".into(), json!(NOW - OIDC_SKEW_SECS));
            }),
        ),
        (
            "issued in the future",
            Box::new(|m| {
                m.insert("iat".into(), json!(NOW + OIDC_SKEW_SECS + 1));
            }),
        ),
        (
            "exp missing",
            Box::new(|m| {
                m.remove("exp");
            }),
        ),
        (
            "nonce",
            Box::new(|m| {
                m.insert("nonce".into(), json!("other"));
            }),
        ),
        (
            "nonce missing",
            Box::new(|m| {
                m.remove("nonce");
            }),
        ),
        (
            "sub empty",
            Box::new(|m| {
                m.insert("sub".into(), json!(""));
            }),
        ),
        (
            "email unverified",
            Box::new(|m| {
                m.insert("email_verified".into(), json!(false));
            }),
        ),
        (
            "email_verified missing",
            Box::new(|m| {
                m.remove("email_verified");
            }),
        ),
        (
            "other domain",
            Box::new(|m| {
                m.insert("email".into(), json!("alice@evil.com"));
            }),
        ),
        (
            "subdomain",
            Box::new(|m| {
                m.insert("email".into(), json!("alice@x.acme.com"));
            }),
        ),
        (
            "look-alike domain",
            Box::new(|m| {
                m.insert("email".into(), json!("alice@evilacme.com"));
            }),
        ),
    ];
    for (what, f) in cases {
        refused(&okta_with(|m| f(m)), &c, what);
    }
    // Inside the skew: accepted.
    let t = okta_with(|m| {
        m.insert("exp".into(), json!(NOW - OIDC_SKEW_SECS + 1));
    });
    assert!(check(&t, &c).is_ok());
}

#[test]
fn bad_headers_and_signatures_refused() {
    let c = config(SsoProvider::Okta);
    let claims = okta_claims();
    // alg none, HMAC, unknown kid, kid of an encryption key, crit, RS256
    // header naming the EC key.
    for (what, h) in [
        ("alg none", json!({ "alg": "none", "kid": "r1" })),
        ("HS256", json!({ "alg": "HS256", "kid": "r1" })),
        ("PS256", json!({ "alg": "PS256", "kid": "r1" })),
        ("unknown kid", json!({ "alg": "RS256", "kid": "zz" })),
        ("no kid", json!({ "alg": "RS256" })),
        ("encryption key", json!({ "alg": "RS256", "kid": "enc" })),
        (
            "crit",
            json!({ "alg": "RS256", "kid": "r1", "crit": ["x"] }),
        ),
        (
            "alg and key family differ",
            json!({ "alg": "RS256", "kid": "e1" }),
        ),
    ] {
        refused(&sign(&h, &claims, Key::Rsa), &c, what);
    }
    let good = sign(&rs_header(), &claims, Key::Rsa);
    // A changed payload under the old signature.
    let parts: Vec<&str> = good.split('.').collect();
    let mut other = okta_claims();
    other["email"] = json!("bob@acme.com");
    let forged = format!(
        "{}.{}.{}",
        parts[0],
        b64(&serde_json::to_vec(&other).unwrap()),
        parts[2]
    );
    refused(&forged, &c, "payload swapped");
    refused(&format!("{}.{}", parts[0], parts[1]), &c, "two parts");
    refused(&format!("{good}.x"), &c, "four parts");
    refused(&good.replace('.', "!"), &c, "not base64");
    refused(&"a".repeat(9000), &c, "oversized");
    // A JWKS that is not a key set, or too big.
    assert!(verify_id_token(&good, b"[]", &c, NONCE, NOW).is_err());
    assert!(verify_id_token(&good, &vec![b' '; 70_000], &c, NONCE, NOW).is_err());
}

#[test]
fn google_needs_hd() {
    let c = config(SsoProvider::Google);
    let base = json!({
        "iss": "https://accounts.google.com", "aud": "client-1", "sub": "1092",
        "exp": NOW + 600, "iat": NOW, "nonce": NONCE, "hd": "acme.com",
        "email": "alice@acme.com", "email_verified": true,
    });
    assert!(check(&sign(&rs_header(), &base, Key::Rsa), &c).is_ok());
    let mut bare = base.clone();
    bare["iss"] = json!("accounts.google.com");
    assert!(check(&sign(&rs_header(), &bare, Key::Rsa), &c).is_ok());
    let mut no_hd = base.clone();
    no_hd.as_object_mut().unwrap().remove("hd");
    refused(
        &sign(&rs_header(), &no_hd, Key::Rsa),
        &c,
        "gmail.com account has no hd",
    );
    let mut other_hd = base.clone();
    other_hd["hd"] = json!("evil.com");
    refused(
        &sign(&rs_header(), &other_hd, Key::Rsa),
        &c,
        "other workspace",
    );
    // The bare issuer is Google's only.
    let okta = config(SsoProvider::Okta);
    let mut t = okta_claims();
    t["iss"] = json!("acme.okta.com");
    refused(
        &sign(&rs_header(), &t, Key::Rsa),
        &okta,
        "bare issuer outside Google",
    );
}

#[test]
fn entra_needs_the_tenant() {
    let c = config(SsoProvider::Entra {
        tenant: TENANT.into(),
    });
    let base = json!({
        "iss": format!("https://login.microsoftonline.com/{TENANT}/v2.0"), "aud": "client-1",
        "sub": "AAAA", "exp": NOW + 600, "iat": NOW, "nonce": NONCE, "tid": TENANT,
        "preferred_username": "alice@acme.com", "email": "someone@gmail.com",
    });
    let id = check(&sign(&rs_header(), &base, Key::Rsa), &c).unwrap();
    assert_eq!(
        id.email, "alice@acme.com",
        "the UPN counts, not the unverified email"
    );
    let mut other = base.clone();
    other["tid"] = json!("00000000-0000-0000-0000-000000000000");
    refused(&sign(&rs_header(), &other, Key::Rsa), &c, "other tenant");
    let mut upn_out = base.clone();
    upn_out["preferred_username"] = json!("alice@evil.com");
    refused(
        &sign(&rs_header(), &upn_out, Key::Rsa),
        &c,
        "UPN outside the domains",
    );
}

#[test]
fn join_nonce_binds_the_request() {
    assert_eq!(sso_join_nonce(b"body"), sso_join_nonce(b"body"));
    assert_ne!(sso_join_nonce(b"body"), sso_join_nonce(b"bodz"));
}

// ------------------------------------------------------ signed config

fn pinned() -> &'static RosterBody {
    std_org().roster(3)
}

fn signed(body: SsoConfigBody, by: u8) -> SignedSsoConfig {
    let d = std_org().dev(by);
    sign_sso_config(body, &d.public, &d.keys).unwrap()
}

#[test]
fn owner_and_admin_publish() {
    let b = config(SsoProvider::Okta);
    let rec = signed(b.clone(), ACC_O);
    let wire = rec.encode();
    assert_eq!(SignedSsoConfig::decode(&wire).unwrap(), rec);
    assert_eq!(accept_sso_config(pinned(), None, &rec).unwrap(), b);
    assert_eq!(
        accept_sso_config(pinned(), None, &signed(b.clone(), ACC_A)).unwrap(),
        b
    );
}

#[test]
fn other_roles_refused() {
    let b = config(SsoProvider::Okta);
    for acc in [ACC_U, ACC_P, ACC_M] {
        match accept_sso_config(pinned(), None, &signed(b.clone(), acc)) {
            Err(Error::Integrity(IntegrityError::OrgRoleDenied)) => {}
            other => panic!("account {acc}: {other:?}"),
        }
    }
    // A suspended admin.
    let mut r = pinned().clone();
    r.members
        .iter_mut()
        .find(|m| m.account_id == acct(ACC_A))
        .unwrap()
        .state = MemberState::Suspended;
    assert!(accept_sso_config(&r, None, &signed(b.clone(), ACC_A)).is_err());
    // A device nobody holds.
    let stranger = device(0x77);
    let rec = sign_sso_config(b.clone(), &stranger.public, &stranger.keys).unwrap();
    assert!(accept_sso_config(pinned(), None, &rec).is_err());
    // Another org.
    let mut other = b;
    other.org_id = onepass_core::org::OrgId([9; 16]);
    assert!(matches!(
        accept_sso_config(pinned(), None, &signed(other, ACC_O)),
        Err(Error::Integrity(IntegrityError::WrongContext))
    ));
}

#[test]
fn tampered_body_refused() {
    let mut rec = signed(config(SsoProvider::Okta), ACC_O);
    rec.body.issuer = "https://evil.okta.com".into();
    assert!(accept_sso_config(pinned(), None, &rec).is_err());
}

#[test]
fn chain_moves_forward_only() {
    let b1 = config(SsoProvider::Okta);
    let mut b2 = b1.clone();
    b2.seq = 2;
    b2.prev_hash = b1.hash();
    b2.session_hours = 0;
    let r2 = signed(b2.clone(), ACC_A);
    assert_eq!(accept_sso_config(pinned(), Some(&b1), &r2).unwrap(), b2);
    // Same record again: idempotent.
    assert_eq!(accept_sso_config(pinned(), Some(&b2), &r2).unwrap(), b2);
    // Back to seq 1: rollback.
    let rollback = |r| matches!(r, Err(Error::Integrity(IntegrityError::OrgSsoRollback)));
    assert!(rollback(accept_sso_config(
        pinned(),
        Some(&b2),
        &signed(b1.clone(), ACC_O)
    )));
    // A fork at seq 2.
    let mut fork = b2.clone();
    fork.session_hours = 1;
    let mut b3 = b2.clone();
    b3.seq = 3;
    b3.prev_hash = fork.hash();
    assert!(rollback(accept_sso_config(
        pinned(),
        Some(&b2),
        &signed(b3, ACC_O)
    )));
    // Skipping a seq.
    let mut b4 = b2.clone();
    b4.seq = 4;
    b4.prev_hash = b2.hash();
    assert!(rollback(accept_sso_config(
        pinned(),
        Some(&b2),
        &signed(b4, ACC_O)
    )));
}
