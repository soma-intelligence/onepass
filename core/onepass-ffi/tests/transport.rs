//! Watchtower check 18 (transport encryption) over the UniFFI surface. Run
//! with `--features dev-fast-kdf`.

use std::sync::Arc;

use onepass_ffi::transport::{transport_client_hello, transport_parse};
use onepass_ffi::watchtower::FfiWatchtowerOptions;
use onepass_ffi::*;
use tempfile::TempDir;

const FAST: FfiKdfParams = FfiKdfParams {
    m_kib: 8192,
    t: 1,
    p: 1,
};

const CLOUDFLARE: &[u8] =
    include_bytes!("../../onepass-core/tests/fixtures/transport/cloudflare_pq.bin");
const GITHUB: &[u8] =
    include_bytes!("../../onepass-core/tests/fixtures/transport/github_x25519.bin");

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

fn login(fx: &Fixture, title: &str, urls: &[&str]) -> FfiItem {
    let mut item = fx
        .session
        .new_item(fx.vault_id.clone(), FfiItemType::Login, title.into())
        .unwrap();
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "username" {
            f.value = FfiFieldValue::Text {
                value: "camille@exemple.fr".into(),
            };
        }
    }
    item.urls = urls
        .iter()
        .enumerate()
        .map(|(i, u)| FfiUrl {
            label: String::new(),
            url: (*u).into(),
            rule: FfiMatchRule::Domain,
            primary: i == 0,
        })
        .collect();
    fx.session.save_item(item).unwrap()
}

fn options(history: Option<Vec<u8>>) -> FfiWatchtowerOptions {
    FfiWatchtowerOptions {
        expiry_warning_days: 30,
        old_password_days: 365,
        ranges: None,
        excluded_vault_ids: vec![],
        breach_catalog: None,
        site_pack: None,
        transport_history: history,
    }
}

fn observation(host: &str, at: i64, state: &str, group: &str) -> String {
    format!(
        r#"{{"host":"{host}","port":443,"observed_at":{at},"tls_version":"1.3","kex":{{"state":"{state}","group":"{group}"}},"cert_key":{{"kind":"rsa","bits":2048}},"hsts":null}}"#
    )
}

#[test]
fn transport_record_then_report() {
    let fx = fixture();
    let bank = login(&fx, "Banque", &["https://www.credit-agricole.fr/"]);
    let gh = login(
        &fx,
        "GitHub",
        &["https://github.com/login", "https://gist.github.com"],
    );
    let _local = login(&fx, "NAS", &["https://nas.local"]);

    let targets = fx.session.transport_probe_targets(vec![]).unwrap();
    let hosts: Vec<_> = targets.iter().map(|t| t.host.as_str()).collect();
    assert_eq!(
        hosts,
        ["gist.github.com", "github.com", "www.credit-agricole.fr"]
    );

    let obs = format!(
        "[{},{}]",
        observation("www.credit-agricole.fr", 1_764_892_800, "classic", "tls1.2"),
        observation("github.com", 1_764_892_800, "classic", "x25519"),
    );
    let sealed = fx.session.transport_record(None, obs.into_bytes()).unwrap();
    assert!(!sealed.windows(10).any(|w| w == b"github.com"), "sealed");

    let report = fx
        .session
        .watchtower_report(options(Some(sealed.clone())))
        .unwrap();
    assert!(report.transport_checked);
    let check = report
        .checks
        .iter()
        .find(|c| c.check == "transport")
        .unwrap();
    assert_eq!(check.findings, 2);
    // Bank first: high before medium.
    assert_eq!(check.transport_rows[0].item_id, bank.id);
    assert_eq!(check.transport_rows[0].severity, "high");
    assert_eq!(check.transport_rows[0].category, "bank");
    assert_eq!(check.transport_rows[0].advice, "enable_2fa_if_offered");
    assert_eq!(check.transport_rows[0].cert.as_deref(), Some("RSA 2048"));
    assert_eq!(check.transport_rows[1].item_id, gh.id);
    assert_eq!(check.transport_rows[1].severity, "medium");
    assert_eq!(report.checks.len(), 20);

    // Due: both just probed, the gist host never.
    let due = fx
        .session
        .transport_due(
            Some(sealed),
            vec!["github.com".into(), "gist.github.com".into()],
            1_764_892_800 + 86_400,
        )
        .unwrap();
    assert_eq!(due, ["gist.github.com"]);
}

#[test]
fn report_without_history_is_unchecked() {
    let fx = fixture();
    login(&fx, "GitHub", &["https://github.com"]);
    let report = fx.session.watchtower_report(options(None)).unwrap();
    assert!(!report.transport_checked);
    let check = report
        .checks
        .iter()
        .find(|c| c.check == "transport")
        .unwrap();
    assert_eq!(check.findings, 0);
}

#[test]
fn upgraded_site_asks_for_a_new_password() {
    let fx = fixture();
    let gh = login(&fx, "GitHub", &["https://github.com"]);
    // Classic far in the future of the item's creation, then PQ.
    let first = format!(
        "[{}]",
        observation("github.com", 4_000_000_000, "classic", "x25519")
    );
    let sealed = fx
        .session
        .transport_record(None, first.into_bytes())
        .unwrap();
    let second = format!(
        "[{}]",
        observation("github.com", 4_000_864_000, "pq", "X25519MLKEM768")
    );
    let sealed = fx
        .session
        .transport_record(Some(sealed), second.into_bytes())
        .unwrap();
    let report = fx.session.watchtower_report(options(Some(sealed))).unwrap();
    let rows = &report
        .checks
        .iter()
        .find(|c| c.check == "transport")
        .unwrap()
        .transport_rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].item_id, gh.id);
    assert_eq!(rows[0].advice, "change_password");
    assert_eq!(rows[0].state, "pq_upgraded");
    assert_eq!(rows[0].pq_since.as_deref(), Some("2096-10-12"));
}

#[test]
fn bad_observations_are_invalid_input() {
    let fx = fixture();
    let err = fx
        .session
        .transport_record(None, b"not json".to_vec())
        .unwrap_err();
    assert!(matches!(err, OnePassError::InvalidInput { .. }), "{err:?}");
    // An unreadable sealed blob is an empty history, not an error.
    let ok = fx
        .session
        .transport_record(Some(b"garbage".to_vec()), b"[]".to_vec());
    assert!(ok.is_ok());
}

#[test]
fn parse_incomplete_and_alert() {
    let p = transport_parse(GITHUB[..20].to_vec());
    assert!(!p.complete);
    let p = transport_parse(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
    assert!(p.complete);
    assert_eq!(p.kex_state, "unknown");
    assert_eq!(p.reason.as_deref(), Some("alert:40"));
    let p = transport_parse(CLOUDFLARE.to_vec());
    assert_eq!(p.kex_state, "pq");
    assert_eq!(p.group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(p.tls_version.as_deref(), Some("1.3"));
}

#[test]
fn fake_split_reads() {
    // The app appends 7 bytes at a time and asks again each time.
    let mut buf = Vec::new();
    let mut complete_at = None;
    for (i, chunk) in GITHUB.chunks(7).enumerate() {
        buf.extend_from_slice(chunk);
        let p = transport_parse(buf.clone());
        if p.complete {
            assert_eq!(p.kex_state, "classic");
            assert_eq!(p.group.as_deref(), Some("x25519"));
            complete_at = Some(i);
            break;
        }
    }
    assert!(complete_at.is_some());
}

#[test]
fn client_hellos() {
    assert!(
        transport_client_hello("github.com".into(), true)
            .unwrap()
            .len()
            > 1300
    );
    assert!(
        transport_client_hello("github.com".into(), false)
            .unwrap()
            .len()
            < 400
    );
    assert!(transport_client_hello("bücher.de".into(), true).is_err());
}
