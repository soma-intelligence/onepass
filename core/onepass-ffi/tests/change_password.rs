//! "Changer pour moi" over the UniFFI surface: save before submit, confirm,
//! rollback. Run with `--features dev-fast-kdf`.

use std::sync::Arc;

use onepass_ffi::*;
use tempfile::TempDir;

const FAST: FfiKdfParams = FfiKdfParams {
    m_kib: 8192,
    t: 1,
    p: 1,
};
const TAG: &str = "onepass:pending-change";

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

fn login(fx: &Fixture, password: &str) -> FfiItem {
    let mut item = fx
        .session
        .new_item(fx.vault_id.clone(), FfiItemType::Login, "Site".into())
        .unwrap();
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        match f.id.as_str() {
            "username" => {
                f.value = FfiFieldValue::Text {
                    value: "camille@exemple.fr".into(),
                }
            }
            "password" => {
                f.value = FfiFieldValue::Password {
                    value: password.into(),
                }
            }
            _ => {}
        }
    }
    fx.session.save_item(item).unwrap()
}

fn password(item: &FfiItem) -> String {
    item.sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find_map(|f| match (&f.id[..], &f.value) {
            ("password", FfiFieldValue::Password { value }) => Some(value.clone()),
            _ => None,
        })
        .unwrap()
}

#[test]
fn begin_saves_before_submit_and_confirm_drops_the_tag() {
    let fx = fixture();
    let item = login(&fx, "Ancien-1");
    let (v, i) = (fx.vault_id.clone(), item.id.clone());

    let begun = fx
        .session
        .change_begin(v.clone(), i.clone(), "Nouveau-2".into())
        .unwrap();
    assert_eq!(password(&begun), "Nouveau-2");
    assert!(begun.tags.iter().any(|t| t == TAG));
    // Stored, not just returned: a crash here keeps both passwords.
    let stored = fx.session.item(v.clone(), i.clone()).unwrap();
    assert_eq!(password(&stored), "Nouveau-2");
    let history = fx.session.password_history(v.clone(), i.clone()).unwrap();
    assert!(history.iter().any(|h| h.value == "Ancien-1"));
    assert!(fx.session.change_pending(v.clone(), i.clone()).unwrap());

    let done = fx.session.change_confirm(v.clone(), i.clone()).unwrap();
    assert!(!done.tags.iter().any(|t| t == TAG));
    assert_eq!(password(&done), "Nouveau-2");
    assert!(!fx.session.change_pending(v, i).unwrap());
}

#[test]
fn rollback_restores_the_old_password() {
    let fx = fixture();
    let item = login(&fx, "Ancien-1");
    let (v, i) = (fx.vault_id.clone(), item.id.clone());
    fx.session
        .change_begin(v.clone(), i.clone(), "Refuse-3".into())
        .unwrap();
    let back = fx.session.change_rollback(v.clone(), i.clone()).unwrap();
    assert_eq!(password(&back), "Ancien-1");
    assert!(!back.tags.iter().any(|t| t == TAG));
    let history = fx.session.password_history(v.clone(), i.clone()).unwrap();
    assert!(!history.iter().any(|h| h.value == "Refuse-3"));
    // A second try is allowed.
    fx.session.change_begin(v, i, "Encore-4".into()).unwrap();
}

#[test]
fn refusals_carry_stable_ids() {
    let fx = fixture();
    let item = login(&fx, "Ancien-1");
    let (v, i) = (fx.vault_id.clone(), item.id.clone());
    let id = |e: OnePassError| e.to_string();
    let err = fx.session.change_confirm(v.clone(), i.clone()).unwrap_err();
    assert!(id(err).contains("not_pending"));
    let err = fx
        .session
        .change_begin(v.clone(), i.clone(), "Ancien-1".into())
        .unwrap_err();
    assert!(id(err).contains("bad_password"));
    fx.session
        .change_begin(v.clone(), i.clone(), "Nouveau-2".into())
        .unwrap();
    let err = fx
        .session
        .change_begin(v.clone(), i.clone(), "Autre-3".into())
        .unwrap_err();
    assert!(id(err).contains("already_pending"));
    let mut note = fx
        .session
        .new_item(v.clone(), FfiItemType::SecureNote, "Note".into())
        .unwrap();
    for f in note.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "content" {
            f.value = FfiFieldValue::Text {
                value: "texte".into(),
            };
        }
    }
    let note = fx.session.save_item(note).unwrap();
    let err = fx.session.change_begin(v, note.id, "x".into()).unwrap_err();
    assert!(id(err).contains("not_a_login"));
}
