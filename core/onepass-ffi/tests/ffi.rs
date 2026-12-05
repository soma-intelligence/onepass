//! Integration tests of the UniFFI surface, called as plain Rust.
//! Run with `--features dev-fast-kdf`: accounts use fast Argon2id parameters.

use std::path::Path;
use std::sync::Arc;

use onepass_ffi::*;
use tempfile::TempDir;

const PASSWORD: &str = "Café-étoile";
const ABOUT: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const FAST: FfiKdfParams = FfiKdfParams {
    m_kib: 8192,
    t: 1,
    p: 1,
};

struct Fixture {
    _dir: TempDir,
    path: String,
    session: Arc<Session>,
    secret_key: String,
    vault_id: String,
}

fn db_path(dir: &Path) -> String {
    dir.join("onepass.db").to_string_lossy().into_owned()
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path());
    let created = create_account_with_kdf(path.clone(), PASSWORD.into(), FAST).unwrap();
    let vault_id = created.session.vaults().unwrap()[0].id.clone();
    Fixture {
        _dir: dir,
        path,
        session: created.session,
        secret_key: created.secret_key,
        vault_id,
    }
}

fn text(value: &str) -> FfiFieldValue {
    FfiFieldValue::Text {
        value: value.into(),
    }
}

/// A valid fictitious value for each kind of field.
fn dummy(item_type: FfiItemType, field: &FfiField) -> FfiFieldValue {
    match (item_type, field.id.as_str()) {
        (FfiItemType::CreditCard, "number") => return text("4111111111111111"),
        (FfiItemType::BankAccount, "iban") => return text("FR7630006000011234567890189"),
        _ => {}
    }
    match field.kind {
        FfiFieldType::Text => text("Projet Atlas"),
        FfiFieldType::Concealed => FfiFieldValue::Concealed {
            value: "secret-42".into(),
        },
        FfiFieldType::Password => FfiFieldValue::Password {
            value: "Mot-de-passe-Atlas-7".into(),
        },
        FfiFieldType::Url => FfiFieldValue::Url {
            value: "https://exemple.fr".into(),
        },
        FfiFieldType::Email => FfiFieldValue::Email {
            value: "camille.durand@exemple.fr".into(),
        },
        FfiFieldType::Phone => FfiFieldValue::Phone {
            value: "+33102030405".into(),
        },
        FfiFieldType::Date => FfiFieldValue::Date {
            value: FfiDate {
                year: 2026,
                month: 1,
                day: 15,
            },
        },
        FfiFieldType::MonthYear => FfiFieldValue::MonthYear {
            year: 2030,
            month: 12,
        },
        FfiFieldType::Number => FfiFieldValue::Number { value: 42 },
        FfiFieldType::Money => FfiFieldValue::Money {
            minor_units: 1250,
            currency: "EUR".into(),
        },
        FfiFieldType::Address => FfiFieldValue::Address {
            value: FfiAddress {
                line1: "12 rue des Lilas".into(),
                line2: String::new(),
                city: "Lyon".into(),
                postal_code: "69001".into(),
                region: "Auvergne-Rhône-Alpes".into(),
                country: "FR".into(),
            },
        },
        FfiFieldType::Menu => FfiFieldValue::Menu {
            value: menu_options(item_type, field.id.clone())
                .first()
                .cloned()
                .unwrap_or_else(|| "oui".into()),
        },
        FfiFieldType::Otp => FfiFieldValue::Otp {
            value: "otpauth://totp/Exemple:camille?secret=GEZDGNBVGY3TQOJQ&issuer=Exemple".into(),
        },
        FfiFieldType::SshKey => FfiFieldValue::SshKey {
            value: FfiSshKey {
                private_pem: "-----BEGIN FAKE KEY-----\nAAAA\n-----END FAKE KEY-----".into(),
                public_openssh: "ssh-ed25519 AAAAexemple camille@exemple.fr".into(),
                fingerprint_sha256: "SHA256:exemple".into(),
            },
        },
        FfiFieldType::Location => FfiFieldValue::Location {
            value: FfiLocation {
                label: "Maison".into(),
                address: Some("12 rue des Lilas".into()),
                lat: 45.75,
                lon: 4.85,
                radius_m: 150,
                suggest_nearby: true,
            },
        },
        FfiFieldType::Mnemonic => FfiFieldValue::Mnemonic {
            value: ABOUT.into(),
        },
        FfiFieldType::Barcode => FfiFieldValue::Barcode {
            value: "123456789012".into(),
            format: FfiBarcodeFormat::Code128,
        },
        FfiFieldType::ItemLink => FfiFieldValue::ItemLink {
            item_id: "0123456789abcdef0123456789abcdef".into(),
        },
        FfiFieldType::File => FfiFieldValue::File {
            value: FfiAttachment {
                id: "fedcba9876543210fedcba9876543210".into(),
                name: "attestation.pdf".into(),
                size: 2048,
                mime: "application/pdf".into(),
            },
        },
        // Passkeys are not creatable from the UI.
        FfiFieldType::Passkey => FfiFieldValue::Empty,
    }
}

fn fill(item: &mut FfiItem) {
    let item_type = item.item_type;
    for section in &mut item.sections {
        for field in &mut section.fields {
            // A national number is checked against its country: leave both empty.
            if item_type == FfiItemType::SocialSecurityNumber && field.id == "country" {
                continue;
            }
            if item_type == FfiItemType::SocialSecurityNumber && field.id == "number" {
                field.value = text("123456");
                continue;
            }
            // The chip badge only holds over the chip's own MRZ: save_item drops it over
            // dummy values (scan.rs, save_item_drops_the_chip_badge_on_identity_edits).
            if item_type == FfiItemType::Passport && field.id == "chip_status" {
                continue;
            }
            field.value = dummy(item_type, field);
        }
    }
}

fn set_password(item: &mut FfiItem, value: &str) {
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "password" {
            f.value = FfiFieldValue::Password {
                value: value.into(),
            };
        }
    }
}

fn login(fx: &Fixture, title: &str) -> FfiItem {
    fx.session
        .new_item(fx.vault_id.clone(), FfiItemType::Login, title.into())
        .unwrap()
}

fn saved_login(fx: &Fixture, password: &str) -> FfiItem {
    let mut item = login(fx, "Exemple");
    set_username(&mut item, "camille@exemple.fr");
    set_password(&mut item, password);
    fx.session.save_item(item).unwrap()
}

fn set_username(item: &mut FfiItem, value: &str) {
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "username" {
            f.value = text(value);
        }
    }
}

// ---- accounts -------------------------------------------------------------

#[test]
fn create_then_unlock_with_password_and_auk() {
    let fx = fixture();
    assert!(has_account(fx.path.clone()).unwrap());
    let account_id = fx.session.account_id();
    assert_eq!(account_id.len(), 32);
    fx.session.lock();

    let unlocked =
        unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone()).unwrap();
    assert_eq!(unlocked.session.account_id(), account_id);
    assert_eq!(unlocked.auk.len(), 32);
    assert_eq!(unlocked.session.vaults().unwrap().len(), 1);
    unlocked.session.lock();

    let session = unlock_with_auk(fx.path.clone(), unlocked.auk).unwrap();
    assert_eq!(session.account_id(), account_id);
    assert_eq!(session.vaults().unwrap()[0].id, fx.vault_id);
    assert!(unlock_with_auk(fx.path.clone(), vec![0; 5]).is_err());
}

#[test]
fn wrong_password_is_wrong_password() {
    let fx = fixture();
    fx.session.lock();
    let err = unlock_with_password(fx.path.clone(), "mauvais".into(), fx.secret_key.clone())
        .err()
        .unwrap();
    assert_eq!(err, OnePassError::WrongPassword);
}

#[test]
fn unlock_accepts_decomposed_accents() {
    let fx = fixture();
    fx.session.lock();
    let nfd = "Cafe\u{301}-e\u{301}toile";
    assert_ne!(nfd, PASSWORD);
    let unlocked =
        unlock_with_password(fx.path.clone(), nfd.into(), fx.secret_key.clone()).unwrap();
    assert_eq!(unlocked.session.vaults().unwrap().len(), 1);
}

#[test]
fn create_refuses_existing_account() {
    let fx = fixture();
    let err = create_account_with_kdf(fx.path.clone(), "autre".into(), FAST)
        .err()
        .unwrap();
    assert_eq!(
        err,
        OnePassError::InvalidInput {
            what: "account exists".into()
        }
    );
    // The first account is untouched.
    assert_eq!(fx.session.vaults().unwrap().len(), 1);
}

#[test]
fn kdf_under_the_floor_is_refused() {
    let dir = TempDir::new().unwrap();
    let weak = FfiKdfParams {
        m_kib: 1024,
        t: 1,
        p: 1,
    };
    let err = create_account_with_kdf(db_path(dir.path()), "x".into(), weak)
        .err()
        .unwrap();
    assert_eq!(
        err,
        OnePassError::InvalidInput {
            what: "kdf params".into()
        }
    );
}

#[test]
fn normalize_secret_key_accepts_lowercase_and_missing_dashes() {
    let fx = fixture();
    let typed = fx.secret_key.replace('-', " ").to_lowercase();
    assert_eq!(normalize_secret_key(typed).unwrap(), fx.secret_key);
    assert_eq!(
        normalize_secret_key(fx.secret_key.replace('-', "").to_lowercase()).unwrap(),
        fx.secret_key
    );
    assert!(matches!(
        normalize_secret_key("pas une clé".into()),
        Err(OnePassError::InvalidInput { .. })
    ));
}

// ---- items ----------------------------------------------------------------

#[test]
fn item_roundtrip_all_26_types() {
    let fx = fixture();
    let types = item_types();
    assert_eq!(types.len(), 26);
    for info in types {
        assert!(!info.label.is_empty());
        let mut item = fx
            .session
            .new_item(fx.vault_id.clone(), info.item_type, "Projet Atlas".into())
            .unwrap();
        assert_eq!(item.sections, template(info.item_type));
        fill(&mut item);
        item.tags = vec!["atlas".into(), "test".into()];
        item.notes = "Note de test".into();
        item.urls = vec![FfiUrl {
            label: "site".into(),
            url: "https://exemple.fr".into(),
            rule: FfiMatchRule::ExactHost,
            primary: true,
        }];
        item.expires = Some(FfiDate {
            year: 2031,
            month: 2,
            day: 28,
        });
        item.rotate_every_days = Some(90);
        let saved = fx
            .session
            .save_item(item.clone())
            .unwrap_or_else(|e| panic!("{:?}: {e:?}", info.item_type));
        let fetched = fx
            .session
            .item(fx.vault_id.clone(), item.id.clone())
            .unwrap();
        assert_eq!(fetched, saved, "{:?}", info.item_type);
        assert_eq!(fetched.sections, item.sections, "{:?}", info.item_type);
        assert_eq!(fetched.title, item.title);
        assert_eq!(fetched.tags, item.tags);
        assert_eq!(fetched.urls, item.urls);
        assert_eq!(fetched.expires, item.expires);
        assert_eq!(fetched.item_type, info.item_type);
    }
    assert_eq!(fx.session.item_summaries().unwrap().len(), 26);
}

#[test]
fn login_methods_and_ids_roundtrip() {
    let fx = fixture();
    let account = saved_login(&fx, "pw-fournisseur-1");
    let mut item = login(&fx, "Site via fournisseur");
    set_username(&mut item, "camille");
    item.login_methods = vec![
        FfiLoginMethod::Password,
        FfiLoginMethod::Passkey,
        FfiLoginMethod::Provider {
            provider: "google".into(),
            account_item_id: account.id.clone(),
            relay_email: None,
        },
        FfiLoginMethod::Provider {
            provider: "oidc:sso.exemple.fr".into(),
            account_item_id: account.id.clone(),
            relay_email: Some("relais@exemple.fr".into()),
        },
    ];
    let saved = fx.session.save_item(item.clone()).unwrap();
    assert_eq!(saved.login_methods, item.login_methods);
    assert_eq!(saved.id.len(), 32);
    assert!(
        saved
            .id
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    );
    item.login_methods = vec![FfiLoginMethod::Provider {
        provider: "inconnu".into(),
        account_item_id: account.id,
        relay_email: None,
    }];
    assert_eq!(
        fx.session.save_item(item).unwrap_err(),
        OnePassError::InvalidInput {
            what: "provider".into()
        }
    );
}

#[test]
fn provider_login_saves_without_username_and_shows_provider() {
    let fx = fixture();
    let account = saved_login(&fx, "pw-fournisseur-2");
    let mut item = login(&fx, "Atlas via GitHub");
    assert!(matches!(
        fx.session.save_item(item.clone()).unwrap_err(),
        OnePassError::Validation { field, .. } if field == "username"
    ));
    item.login_methods = vec![
        FfiLoginMethod::Passkey,
        FfiLoginMethod::Provider {
            provider: "github".into(),
            account_item_id: account.id.clone(),
            relay_email: None,
        },
        FfiLoginMethod::Provider {
            provider: "oidc:sso.exemple.fr".into(),
            account_item_id: account.id.clone(),
            relay_email: None,
        },
    ];
    let saved = fx.session.save_item(item).unwrap();
    let summaries = fx.session.item_summaries().unwrap();
    let row = summaries.iter().find(|s| s.id == saved.id).unwrap();
    assert_eq!(row.subtitle, "");
    assert_eq!(row.sign_in_provider.as_deref(), Some("github"));
    let plain = summaries.iter().find(|s| s.id == account.id).unwrap();
    assert_eq!(plain.sign_in_provider, None);
}

#[test]
fn repeatable_fields_keep_order() {
    let fx = fixture();
    let mut item = login(&fx, "Codes");
    set_username(&mut item, "camille");
    let section = &mut item.sections[0];
    let pos = section
        .fields
        .iter()
        .position(|f| f.id == "backup_codes")
        .unwrap();
    assert!(section.fields[pos].repeatable);
    let mut proto = section.fields[pos].clone();
    for (i, code) in ["code-c", "code-a", "code-b"].iter().enumerate() {
        proto.value = FfiFieldValue::Concealed {
            value: (*code).into(),
        };
        if i == 0 {
            section.fields[pos] = proto.clone();
        } else {
            section.fields.insert(pos + i, proto.clone());
        }
    }
    let saved = fx.session.save_item(item).unwrap();
    let fetched = fx.session.item(fx.vault_id.clone(), saved.id).unwrap();
    let codes: Vec<String> = fetched.sections[0]
        .fields
        .iter()
        .filter(|f| f.id == "backup_codes")
        .map(|f| match &f.value {
            FfiFieldValue::Concealed { value } => value.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(codes, ["code-c", "code-a", "code-b"]);
}

#[test]
fn password_change_goes_to_history() {
    let fx = fixture();
    let saved = saved_login(&fx, "ancien-mdp-1");
    assert_eq!(saved.password_history_count, 0);

    let mut edited = saved.clone();
    set_password(&mut edited, "nouveau-mdp-2");
    let saved = fx.session.save_item(edited).unwrap();
    assert_eq!(saved.password_history_count, 1);
    let history = fx
        .session
        .password_history(fx.vault_id.clone(), saved.id.clone())
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].value, "ancien-mdp-1");

    // Saving without a change adds nothing.
    let again = fx.session.save_item(saved.clone()).unwrap();
    assert_eq!(again.password_history_count, 1);
    // A caller cannot rewrite the history.
    let mut forged = saved;
    forged.password_history_count = 0;
    assert_eq!(
        fx.session.save_item(forged).unwrap().password_history_count,
        1
    );
}

/// Store an item holding a passkey through the core, as the extension will.
fn plant_passkey(fx: &Fixture, item_id: &str) {
    use onepass_core::Id;
    use onepass_core::crypto::SecretKey;
    use onepass_core::model::{FieldValue, PasskeyCredential};
    use onepass_core::repo::Repository;
    use onepass_core::sync::SyncStore;
    use time::OffsetDateTime;

    fx.session.lock();
    let store = SyncStore::open(Path::new(&fx.path)).unwrap();
    let device = store.device_state().unwrap();
    let sk = SecretKey::parse(&fx.secret_key).unwrap();
    let mut repo = Repository::unlock(store, PASSWORD, &sk, device).unwrap();
    let vault = repo.vaults().unwrap().remove(0);
    let mut items = repo.items(&vault).unwrap();
    let mut item = items
        .drain(..)
        .find(|i| {
            i.id.0
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                == item_id
        })
        .unwrap();
    let _: Id = item.id;
    item.field_mut("passkeys").unwrap().value = FieldValue::Passkey(PasskeyCredential {
        rp_id: "exemple.fr".into(),
        user_name: "camille".into(),
        user_handle: vec![7; 8],
        credential_id: vec![0xab, 0xcd, 0xef],
        private_key: zeroize::Zeroizing::new(vec![0x5a; 32]),
        created_at: OffsetDateTime::now_utc(),
    });
    repo.save_item(&vault, item).unwrap();
    repo.persist_device_state().unwrap();
}

/// The private key and user handle of the stored passkey, read by the core.
fn stored_passkey(fx: &Fixture, session_unlock: bool) -> (Vec<u8>, Vec<u8>) {
    use onepass_core::crypto::SecretKey;
    use onepass_core::model::FieldValue;
    use onepass_core::repo::Repository;
    use onepass_core::sync::SyncStore;

    if session_unlock {
        fx.session.lock();
    }
    let store = SyncStore::open(Path::new(&fx.path)).unwrap();
    let device = store.device_state().unwrap();
    let sk = SecretKey::parse(&fx.secret_key).unwrap();
    let mut repo = Repository::unlock(store, PASSWORD, &sk, device).unwrap();
    let vault = repo.vaults().unwrap().remove(0);
    for item in repo.items(&vault).unwrap() {
        if let Some(f) = item.field("passkeys")
            && let FieldValue::Passkey(p) = &f.value
        {
            return (p.private_key.to_vec(), p.user_handle.clone());
        }
    }
    panic!("no passkey");
}

#[test]
fn passkey_private_key_never_crosses_and_is_kept() {
    let fx = fixture();
    let saved = saved_login(&fx, "pw-passkey-1");
    plant_passkey(&fx, &saved.id);
    let unlocked =
        unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone()).unwrap();
    let session = unlocked.session;

    let item = session.item(fx.vault_id.clone(), saved.id.clone()).unwrap();
    let passkey = item
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find_map(|f| match &f.value {
            FfiFieldValue::Passkey { value } => Some(value.clone()),
            _ => None,
        })
        .expect("passkey is listed");
    assert_eq!(passkey.credential_id_hex, "abcdef");
    // Nothing the UI receives carries the key bytes (0x5a, "5a5a...").
    assert!(!format!("{item:?}").contains("5a5a"));
    assert!(!format!("{item:?}").contains("90, 90"));

    // Edit the title and the passkey's display name, save, lock.
    let mut edited = item.clone();
    edited.title = "Exemple renommé".into();
    for f in edited.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if let FfiFieldValue::Passkey { value } = &mut f.value {
            value.user_name = "camille.d".into();
        }
    }
    session.save_item(edited).unwrap();
    session.lock();
    let (key, handle) = stored_passkey(&fx, false);
    assert_eq!(key, vec![0x5a; 32]);
    assert_eq!(handle, vec![7; 8]);

    // A passkey the item never held cannot be invented from the UI.
    let session = unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone())
        .unwrap()
        .session;
    let mut forged = session.item(fx.vault_id.clone(), saved.id).unwrap();
    for f in forged.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if let FfiFieldValue::Passkey { value } = &mut f.value {
            value.credential_id_hex = "010203".into();
        }
    }
    assert_eq!(
        session.save_item(forged).unwrap_err(),
        OnePassError::InvalidInput {
            what: "passkey".into()
        }
    );
}

#[test]
fn validation_error_names_field_not_value() {
    let fx = fixture();
    let mut item = fx
        .session
        .new_item(
            fx.vault_id.clone(),
            FfiItemType::CreditCard,
            "Carte Atlas".into(),
        )
        .unwrap();
    fill(&mut item);
    for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "number" {
            f.value = text("4111111111111112");
        }
    }
    let err = fx.session.save_item(item.clone()).unwrap_err();
    assert!(
        matches!(&err, OnePassError::Validation { field, .. } if field == "number"),
        "{err:?}"
    );
    let shown = format!("{err:?} {err}");
    assert!(!shown.contains("4111111111111112"));
    // The same verdict without a session, and nothing was stored.
    assert_eq!(validate_item(item).unwrap(), err);
    assert!(fx.session.item_summaries().unwrap().is_empty());

    let mut ok = fx
        .session
        .new_item(fx.vault_id.clone(), FfiItemType::SecureNote, "Note".into())
        .unwrap();
    assert!(validate_item(ok.clone()).is_some(), "required content");
    fill(&mut ok);
    assert_eq!(validate_item(ok), None);
}

#[test]
fn document_without_file_validates_and_saves() {
    // Attachments come in milestone 5: until then a required file field counts as filled.
    let fx = fixture();
    let item = fx
        .session
        .new_item(
            fx.vault_id.clone(),
            FfiItemType::Document,
            "Attestation".into(),
        )
        .unwrap();
    assert_eq!(validate_item(item.clone()), None);
    let saved = fx.session.save_item(item).unwrap();
    let files = saved
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.id == "files")
        .unwrap();
    // Stored without a file, marked not required until attachments exist.
    assert!(!files.required);
    assert_eq!(files.value, FfiFieldValue::Empty);
    // The template itself still requires files.
    assert!(
        template(FfiItemType::Document)
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.id == "files" && f.required)
    );
    // The title is still checked.
    let mut untitled = saved.clone();
    untitled.title = "  ".into();
    assert!(
        matches!(validate_item(untitled), Some(OnePassError::Validation { field, .. }) if field == "title")
    );
}

#[test]
fn trash_restore_archive_move_delete() {
    let fx = fixture();
    let other = fx
        .session
        .create_vault(FfiVaultMeta {
            name: "Projet Atlas".into(),
            icon: "folder".into(),
            color: "#336699".into(),
            travel_safe: true,
            mcp_access: false,
        })
        .unwrap();
    assert_eq!(fx.session.vaults().unwrap().len(), 2);
    let item = saved_login(&fx, "pw-cycle-1");
    let find = |s: &Session| {
        s.item_summaries()
            .unwrap()
            .into_iter()
            .find(|i| i.id == item.id)
            .unwrap()
    };

    fx.session
        .trash_item(fx.vault_id.clone(), item.id.clone())
        .unwrap();
    assert!(find(&fx.session).trashed_at.is_some());
    fx.session
        .restore_item(fx.vault_id.clone(), item.id.clone())
        .unwrap();
    assert!(find(&fx.session).trashed_at.is_none());

    fx.session
        .archive_item(fx.vault_id.clone(), item.id.clone())
        .unwrap();
    assert!(find(&fx.session).archived);
    fx.session
        .unarchive_item(fx.vault_id.clone(), item.id.clone())
        .unwrap();
    assert!(!find(&fx.session).archived);

    fx.session
        .set_favorite(fx.vault_id.clone(), item.id.clone(), true)
        .unwrap();
    assert!(find(&fx.session).favorite);

    fx.session
        .move_item(item.id.clone(), fx.vault_id.clone(), other.id.clone())
        .unwrap();
    assert_eq!(find(&fx.session).vault_id, other.id);
    assert_eq!(
        fx.session
            .item(fx.vault_id.clone(), item.id.clone())
            .unwrap_err(),
        OnePassError::NotFound
    );
    let counts: Vec<u32> = fx
        .session
        .vaults()
        .unwrap()
        .iter()
        .map(|v| v.item_count)
        .collect();
    assert_eq!(counts.iter().sum::<u32>(), 1);

    fx.session
        .delete_item(other.id.clone(), item.id.clone())
        .unwrap();
    assert!(fx.session.item_summaries().unwrap().is_empty());
    assert_eq!(
        fx.session.item(other.id, item.id).unwrap_err(),
        OnePassError::NotFound
    );
}

#[test]
fn update_vault_renames() {
    let fx = fixture();
    let mut meta = fx.session.vaults().unwrap()[0].meta.clone();
    meta.name = "Famille".into();
    let v = fx.session.update_vault(fx.vault_id.clone(), meta).unwrap();
    assert_eq!(v.meta.name, "Famille");
    assert_eq!(fx.session.vaults().unwrap()[0].meta.name, "Famille");
}

#[test]
fn purge_trash_respects_age() {
    let fx = fixture();
    let kept = saved_login(&fx, "pw-garde-1");
    let doomed = saved_login(&fx, "pw-corbeille-1");
    fx.session
        .trash_item(fx.vault_id.clone(), doomed.id.clone())
        .unwrap();
    // Trashed just now: not old enough for 30 days, nor for 1.
    assert_eq!(fx.session.purge_trash(30).unwrap(), 0);
    assert_eq!(fx.session.purge_trash(1).unwrap(), 0);
    assert_eq!(fx.session.item_summaries().unwrap().len(), 2);
    assert_eq!(fx.session.purge_trash(0).unwrap(), 1);
    let left = fx.session.item_summaries().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, kept.id);
}

#[test]
fn lock_makes_every_call_locked() {
    let fx = fixture();
    let item = saved_login(&fx, "pw-verrou-1");
    let (v, i) = (fx.vault_id.clone(), item.id.clone());
    fx.session.lock();
    let s = &fx.session;
    let meta = FfiVaultMeta {
        name: "x".into(),
        icon: "x".into(),
        color: "x".into(),
        travel_safe: false,
        mcp_access: false,
    };
    let locked = OnePassError::Locked;
    assert_eq!(s.vaults().unwrap_err(), locked);
    assert_eq!(s.create_vault(meta.clone()).unwrap_err(), locked);
    assert_eq!(s.update_vault(v.clone(), meta).unwrap_err(), locked);
    assert_eq!(s.item_summaries().unwrap_err(), locked);
    assert_eq!(s.item(v.clone(), i.clone()).unwrap_err(), locked);
    assert_eq!(
        s.new_item(v.clone(), FfiItemType::Login, "x".into())
            .unwrap_err(),
        locked
    );
    assert_eq!(s.save_item(item).unwrap_err(), locked);
    assert_eq!(s.trash_item(v.clone(), i.clone()).unwrap_err(), locked);
    assert_eq!(s.restore_item(v.clone(), i.clone()).unwrap_err(), locked);
    assert_eq!(s.archive_item(v.clone(), i.clone()).unwrap_err(), locked);
    assert_eq!(s.unarchive_item(v.clone(), i.clone()).unwrap_err(), locked);
    assert_eq!(s.delete_item(v.clone(), i.clone()).unwrap_err(), locked);
    assert_eq!(
        s.set_favorite(v.clone(), i.clone(), true).unwrap_err(),
        locked
    );
    assert_eq!(
        s.move_item(i.clone(), v.clone(), v.clone()).unwrap_err(),
        locked
    );
    assert_eq!(s.purge_trash(0).unwrap_err(), locked);
    assert_eq!(s.password_history(v, i).unwrap_err(), locked);
    assert_eq!(s.rebase_all().unwrap_err(), locked);
    // Locking twice is harmless, and account_id needs no key.
    s.lock();
    assert_eq!(s.account_id().len(), 32);
}

#[test]
fn summaries_have_no_secret_values() {
    let fx = fixture();
    let password = "S3cr3t-Atlas-Pw-91";
    let mut item = login(&fx, "Banque");
    set_username(&mut item, "camille@exemple.fr");
    set_password(&mut item, password);
    item.notes = "note privée".into();
    let saved = fx.session.save_item(item).unwrap();
    let summaries = fx.session.item_summaries().unwrap();
    assert_eq!(summaries.len(), 1);
    let shown = format!("{summaries:?}");
    assert!(!shown.contains(password));
    assert!(!shown.contains("note privée"));
    assert_eq!(summaries[0].subtitle, "camille@exemple.fr");
    assert_eq!(summaries[0].id, saved.id);
    // The debug output of a full item masks secrets too.
    assert!(!format!("{saved:?}").contains(password));
}

#[test]
fn summaries_say_which_items_hold_a_place() {
    let fx = fixture();
    let place = |lat: f64, lon: f64| FfiLocation {
        label: "Lieu".into(),
        address: None,
        lat,
        lon,
        radius_m: 100,
        suggest_nearby: false,
    };
    let named = |title: &str| {
        let mut item = login(&fx, title);
        set_username(&mut item, "camille@exemple.fr");
        item
    };
    let mut placed = named("Boulangerie");
    placed.locations = vec![place(48.8566, 2.3522)];
    let placed = fx.session.save_item(placed).unwrap();
    // The editor's blank location (0, 0) is not a place.
    let mut blank = named("Sans lieu");
    blank.locations = vec![place(0.0, 0.0)];
    let blank = fx.session.save_item(blank).unwrap();
    let plain = fx.session.save_item(named("Banque")).unwrap();
    let summaries = fx.session.item_summaries().unwrap();
    let has = |id: &str| summaries.iter().find(|s| s.id == id).unwrap().has_places;
    assert!(has(&placed.id));
    assert!(!has(&blank.id));
    assert!(!has(&plain.id));
}

// ---- sync -----------------------------------------------------------------

#[test]
fn sync_handle_sees_pending_after_save() {
    let fx = fixture();
    let handle = open_sync_store(fx.path.clone()).unwrap();
    assert!(handle.has_account().unwrap());
    let count_items = |h: &SyncStoreHandle| {
        h.pending_changes()
            .unwrap()
            .iter()
            .filter(|c| c.kind == 5)
            .count()
    };
    let before = count_items(&handle);

    saved_login(&fx, "pw-sync-1");
    assert_eq!(count_items(&handle), before + 1);

    // Pushing everything empties the queue; a new save fills it again.
    for c in handle.pending_changes().unwrap() {
        handle
            .mark_pushed(c.kind, c.id, c.version, Some(vec![1, 2, 3]))
            .unwrap();
    }
    assert!(handle.pending_changes().unwrap().is_empty());
    saved_login(&fx, "pw-sync-2");
    assert_eq!(count_items(&handle), 1);

    handle.set_meta("zone-token".into(), vec![9, 9]).unwrap();
    assert_eq!(handle.meta("zone-token".into()).unwrap(), Some(vec![9, 9]));
    assert_eq!(handle.meta("absent".into()).unwrap(), None);
    assert!(handle.commit_remote().unwrap().is_empty());
    assert!(fx.session.rebase_all().unwrap().is_empty());
    assert_eq!(
        handle.mark_pushed(99, "0".repeat(32), 1, None).unwrap_err(),
        OnePassError::InvalidInput {
            what: "record kind".into()
        }
    );
}

#[test]
fn zone_reset_requeues_missing_records_after_a_full_fetch() {
    let fx = fixture();
    let handle = open_sync_store(fx.path.clone()).unwrap();
    saved_login(&fx, "pw-requeue");
    let first = handle.pending_changes().unwrap();
    for c in &first {
        handle
            .mark_pushed(c.kind, c.id.clone(), c.version, Some(vec![5]))
            .unwrap();
    }
    handle.set_meta("remote.token".into(), vec![1]).unwrap();
    assert!(handle.pending_changes().unwrap().is_empty());
    let some = &first[0];

    handle.begin_zone_reset("remote.token".into()).unwrap();
    assert_eq!(handle.meta("remote.token".into()).unwrap(), None);
    assert_eq!(
        handle.server_meta(some.kind, some.id.clone()).unwrap(),
        None
    );
    assert!(handle.pending_changes().unwrap().is_empty());

    assert!(!handle.finish_full_fetch().unwrap());
    assert_eq!(handle.pending_changes().unwrap().len(), first.len());
    assert!(!handle.finish_full_fetch().unwrap());
}

#[test]
fn locked_handle_stages_and_commits_a_remote_change() {
    let fx = fixture();
    fx.session.lock();
    let handle = open_sync_store(fx.path.clone()).unwrap();
    let id = "00112233445566778899aabbccddeeff".to_string();
    handle
        .stage_remote(FfiRemoteRecord {
            kind: 4,
            id: id.clone(),
            version: 3,
            data: Some(vec![1, 2, 3]),
            server_meta: Some(vec![7]),
        })
        .unwrap();
    handle.commit_remote().unwrap();
    assert_eq!(handle.server_meta(4, id).unwrap(), Some(vec![7]));
}

// ---- free functions -------------------------------------------------------

#[test]
fn totp_now_from_uri_and_base32() {
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let code = totp_now(secret.into(), 59).unwrap();
    assert_eq!(code.code, "287082");
    assert_eq!(code.period, 30);
    assert_eq!(code.remaining, 1);
    let uri = format!("otpauth://totp/Exemple:camille?secret={secret}&issuer=Exemple&digits=8");
    assert_eq!(totp_now(uri, 59).unwrap().code, "94287082");
    assert!(totp_now("pas base32 !!".into(), 59).is_err());
}

#[test]
fn otp_link_accounts_reads_one_link_and_a_migration() {
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let link = format!("otpauth://totp/Exemple:camille?secret={secret}&issuer=Exemple&digits=8");
    let accounts = otp_link_accounts(link).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].issuer.as_deref(), Some("Exemple"));
    assert_eq!(accounts[0].account.as_deref(), Some("camille"));
    assert_eq!(
        totp_now(accounts[0].uri.clone(), 59).unwrap().code,
        "94287082"
    );
    assert!(!format!("{:?}", accounts[0]).contains(secret));

    let migration = "otpauth-migration://offline?data=CjQKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEg5HaXRIdWI6cXVlbnRpbhoGR2l0SHViIAEoATAC";
    let accounts = otp_link_accounts(migration.into()).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].issuer.as_deref(), Some("GitHub"));
    assert_eq!(
        totp_now(accounts[0].uri.clone(), 59).unwrap().code,
        "287082"
    );

    assert!(otp_link_accounts("onepass://item/x".into()).is_err());
}

fn otp_of(item: &FfiItem) -> String {
    item.sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.id == "totp")
        .and_then(|f| match &f.value {
            FfiFieldValue::Otp { value } => Some(value.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

#[test]
fn attach_otp_adds_keeps_conflicts_and_replaces() {
    let f = fixture();
    let item = f
        .session
        .new_item(f.vault_id.clone(), FfiItemType::Login, "Atlas".into())
        .unwrap();
    let a =
        "otpauth://totp/Atlas:ada?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Atlas".to_string();
    let b =
        "otpauth://totp/Atlas:ada?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Atlas".to_string();

    let r = attach_otp(item, a.clone(), false, "Old".into()).unwrap();
    assert_eq!(r.outcome, FfiOtpAttach::Added);
    assert_eq!(otp_of(&r.item), a);

    let r = attach_otp(r.item, a.clone(), false, "Old".into()).unwrap();
    assert_eq!(r.outcome, FfiOtpAttach::Same);

    let r = attach_otp(r.item, b.clone(), false, "Old".into()).unwrap();
    assert_eq!(r.outcome, FfiOtpAttach::Conflict);
    assert_eq!(otp_of(&r.item), a);

    let r = attach_otp(r.item, b.clone(), true, "Old".into()).unwrap();
    assert_eq!(r.outcome, FfiOtpAttach::Replaced);
    assert_eq!(otp_of(&r.item), b);
    let prev = r
        .item
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.id == previous_otp_field_prefix() + "1")
        .expect("previous code kept");
    assert_eq!(prev.label, "Old");
}

#[test]
fn attach_otp_refuses_a_note_and_a_bad_value() {
    let f = fixture();
    let note = f
        .session
        .new_item(f.vault_id.clone(), FfiItemType::SecureNote, "N".into())
        .unwrap();
    assert!(attach_otp(note, "JBSWY3DPEHPK3PXP".into(), true, "Old".into()).is_err());
    let login = f
        .session
        .new_item(f.vault_id.clone(), FfiItemType::Login, "L".into())
        .unwrap();
    assert!(attach_otp(login, "not a seed !!".into(), true, "Old".into()).is_err());
}

#[test]
fn generator_and_catalog_helpers() {
    let pw = generate_password(FfiPasswordRecipe::Characters {
        length: 24,
        digits: true,
        symbols: false,
        avoid_ambiguous: true,
    })
    .unwrap();
    assert_eq!(pw.chars().count(), 24);
    let words = generate_password(FfiPasswordRecipe::Words {
        count: 4,
        separator: "-".into(),
        french: true,
        capitalize: false,
    })
    .unwrap();
    assert_eq!(words.split('-').count(), 4);
    let pin = generate_password(FfiPasswordRecipe::Pin { length: 6 }).unwrap();
    assert!(pin.len() == 6 && pin.chars().all(|c| c.is_ascii_digit()));
    assert!(
        generate_password(FfiPasswordRecipe::Pin { length: 300 }).is_err(),
        "length over u8"
    );
    assert!(
        password_entropy_bits(FfiPasswordRecipe::Pin { length: 6 })
            < password_entropy_bits(FfiPasswordRecipe::Pin { length: 8 })
    );
    assert_eq!(
        password_entropy_bits(FfiPasswordRecipe::Pin { length: 300 }),
        0.0
    );

    assert_eq!(card_brand("4111111111111111".into()), "visa");
    assert_eq!(card_brand("n'importe quoi".into()), "unknown");
    assert!(
        menu_options(FfiItemType::Database, "engine".into()).contains(&"PostgreSQL".to_string())
    );
    assert!(menu_options(FfiItemType::Login, "username".into()).is_empty());
    assert_eq!(item_types()[0].item_type, FfiItemType::Login);
}

#[test]
fn unknown_ids_are_invalid_input_not_a_panic() {
    let fx = fixture();
    assert_eq!(
        fx.session.item("zz".into(), "zz".into()).unwrap_err(),
        OnePassError::InvalidInput { what: "id".into() }
    );
    assert_eq!(
        fx.session.item("0".repeat(32), "0".repeat(32)).unwrap_err(),
        OnePassError::NotFound
    );
}

// ---- fix round 1 ----------------------------------------------------------

#[test]
fn purge_trash_huge_age_is_zero() {
    let fx = fixture();
    let item = saved_login(&fx, "pw-age-1");
    fx.session.trash_item(fx.vault_id.clone(), item.id).unwrap();
    assert_eq!(fx.session.purge_trash(u32::MAX).unwrap(), 0);
    assert_eq!(fx.session.item_summaries().unwrap().len(), 1);
}

#[test]
fn sync_handle_cannot_touch_device_state() {
    let fx = fixture();
    let handle = open_sync_store(fx.path.clone()).unwrap();
    // The core stores the anti-rollback state under this key.
    assert_eq!(handle.meta("device_state".into()).unwrap(), None);
    handle
        .set_meta("device_state".into(), vec![0xff; 4])
        .unwrap();
    assert_eq!(
        handle.meta("device_state".into()).unwrap(),
        Some(vec![0xff; 4])
    );
    // The session still unlocks and keeps working: its state was not replaced.
    fx.session.lock();
    let unlocked =
        unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone()).unwrap();
    assert_eq!(unlocked.session.vaults().unwrap().len(), 1);
    // Reading the raw key through a plain connection shows a namespaced row.
    let conn = rusqlite_free_keys(&fx.path);
    assert!(conn.contains(&"sync.device_state".to_string()));
    assert_eq!(
        conn.iter().filter(|k| k.as_str() == "device_state").count(),
        1,
        "only the core's own row"
    );
}

/// Keys of the `meta` table, read with the sqlite3 CLI-free core API: the
/// handle cannot list keys, so ask SQLite through a second core store.
fn rusqlite_free_keys(path: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for k in ["device_state", "sync.device_state"] {
        let store = onepass_core::sync::SyncStore::open(Path::new(path)).unwrap();
        if store.meta(k).unwrap().is_some() {
            keys.push(k.to_string());
        }
    }
    keys
}

#[test]
fn save_item_with_stale_vault_is_conflict() {
    let fx = fixture();
    let other = fx
        .session
        .create_vault(FfiVaultMeta {
            name: "Projet Atlas".into(),
            icon: "folder".into(),
            color: "#336699".into(),
            travel_safe: false,
            mcp_access: false,
        })
        .unwrap();
    let item = saved_login(&fx, "pw-stale-1");
    fx.session
        .move_item(item.id.clone(), fx.vault_id.clone(), other.id.clone())
        .unwrap();
    // A stale editor still holds the old vault id.
    assert_eq!(
        fx.session.save_item(item).unwrap_err(),
        OnePassError::Conflict
    );
    assert_eq!(fx.session.item_summaries().unwrap().len(), 1);
}

#[test]
fn passkey_metadata_is_not_editable_and_duplicates_are_refused() {
    let fx = fixture();
    let saved = saved_login(&fx, "pw-passkey-2");
    plant_passkey(&fx, &saved.id);
    let session = unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone())
        .unwrap()
        .session;
    let item = session.item(fx.vault_id.clone(), saved.id.clone()).unwrap();
    let passkey_of = |i: &FfiItem| {
        i.sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .find_map(|f| match &f.value {
                FfiFieldValue::Passkey { value } => Some(value.clone()),
                _ => None,
            })
            .unwrap()
    };
    let original = passkey_of(&item);

    let mut edited = item.clone();
    for f in edited.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if let FfiFieldValue::Passkey { value } = &mut f.value {
            value.rp_id = "autre.exemple.fr".into();
            value.created_at = 0;
            value.user_name = "nouveau".into();
        }
    }
    let saved = session.save_item(edited).unwrap();
    let after = passkey_of(&saved);
    assert_eq!(after.rp_id, original.rp_id);
    assert_eq!(after.created_at, original.created_at);
    assert_eq!(after.user_name, "nouveau");

    // The same credential twice in one item.
    let mut dup = saved;
    let field = dup.sections[0]
        .fields
        .iter()
        .find(|f| matches!(f.value, FfiFieldValue::Passkey { .. }))
        .unwrap()
        .clone();
    dup.sections[0].fields.push(field);
    assert_eq!(
        session.save_item(dup).unwrap_err(),
        OnePassError::InvalidInput {
            what: "passkey".into()
        }
    );
}

#[test]
fn month_year_month_must_be_1_to_12() {
    let fx = fixture();
    let mut item = fx
        .session
        .new_item(
            fx.vault_id.clone(),
            FfiItemType::CreditCard,
            "Carte Atlas".into(),
        )
        .unwrap();
    fill(&mut item);
    for bad in [0u8, 13, 255] {
        for f in item.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
            if let FfiFieldValue::MonthYear { month, .. } = &mut f.value {
                *month = bad;
            }
        }
        assert_eq!(
            fx.session.save_item(item.clone()).unwrap_err(),
            OnePassError::InvalidInput {
                what: "month".into()
            }
        );
    }
}

#[test]
fn totp_debug_masks_the_code_and_entropy_matches_generate() {
    let code = totp_now("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(), 59).unwrap();
    assert!(!format!("{code:?}").contains("287082"));
    // Out-of-range recipes: refused by generate, zero entropy.
    for r in [
        FfiPasswordRecipe::Characters {
            length: 3,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        },
        FfiPasswordRecipe::Words {
            count: 0,
            separator: "-".into(),
            french: false,
            capitalize: false,
        },
        FfiPasswordRecipe::Pin { length: 2 },
    ] {
        assert!(generate_password(r.clone()).is_err());
        assert_eq!(password_entropy_bits(r), 0.0);
    }
}

#[test]
fn verify_password_returns_the_auk_and_never_writes_the_device_state() {
    let fx = fixture();
    let unlocked =
        unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone()).unwrap();
    unlocked.session.lock();
    // A device state that an unlock would change (it pins the account).
    {
        let mut store = onepass_core::sync::SyncStore::open(Path::new(&fx.path)).unwrap();
        store
            .set_device_state(&onepass_core::repo::DeviceState::default())
            .unwrap();
    }
    let read_state = || {
        onepass_core::sync::SyncStore::open(Path::new(&fx.path))
            .unwrap()
            .device_state()
            .unwrap()
    };
    let auk = verify_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone()).unwrap();
    assert_eq!(auk, unlocked.auk);
    assert_eq!(read_state(), onepass_core::repo::DeviceState::default());
    assert_eq!(
        verify_password(fx.path.clone(), "mauvais".into(), fx.secret_key.clone()),
        Err(OnePassError::WrongPassword)
    );
    // A real unlock does persist.
    let again =
        unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone()).unwrap();
    again.session.lock();
    assert!(read_state().pinned.is_some());
}

#[test]
fn store_state_and_create_refuse_a_pinned_account_that_disappeared() {
    let fx = fixture();
    assert_eq!(
        store_state(fx.path.clone()).unwrap(),
        FfiStoreState::Account
    );
    let handle = open_sync_store(fx.path.clone()).unwrap();
    assert_eq!(handle.store_state().unwrap(), FfiStoreState::Account);
    fx.session.lock();
    // Push the local rows to base, then a "server" deletes the account
    // records: commit_remote ignores those deletions.
    for c in handle.pending_changes().unwrap() {
        handle
            .mark_pushed(c.kind, c.id, c.version, Some(vec![1]))
            .unwrap();
    }
    assert!(handle.pending_changes().unwrap().is_empty());
    let account_id = fx.session.account_id();
    for kind in [1u8, 2] {
        handle
            .stage_remote(FfiRemoteRecord {
                kind,
                id: account_id.clone(),
                version: 1,
                data: None,
                server_meta: None,
            })
            .unwrap();
    }
    handle.commit_remote().unwrap();
    assert_eq!(
        store_state(fx.path.clone()).unwrap(),
        FfiStoreState::Account
    );

    // The params record disappears anyway (a damaged file, here a local
    // tombstone hiding it): pinned but missing.
    {
        use onepass_core::store::{RecordKind, RecordStore};
        let mut store = onepass_core::sync::SyncStore::open(Path::new(&fx.path)).unwrap();
        let id = store.list(RecordKind::AccountParams).unwrap()[0].id;
        store.delete(RecordKind::AccountParams, id).unwrap();
    }
    assert_eq!(
        store_state(fx.path.clone()).unwrap(),
        FfiStoreState::PinnedButMissing
    );
    assert!(!has_account(fx.path.clone()).unwrap());
    let err = create_account_with_kdf(fx.path.clone(), "autre".into(), FAST)
        .err()
        .unwrap();
    assert_eq!(
        err,
        OnePassError::Integrity {
            kind: "account_missing".into()
        }
    );
}

#[test]
fn reset_store_empties_the_file_while_a_handle_stays_open() {
    let fx = fixture();
    let handle = open_sync_store(fx.path.clone()).unwrap();
    handle.set_meta("token".into(), vec![1, 2]).unwrap();
    assert!(!handle.pending_changes().unwrap().is_empty());
    fx.session.lock();
    reset_store(fx.path.clone()).unwrap();
    assert_eq!(store_state(fx.path.clone()).unwrap(), FfiStoreState::Empty);
    // The open handle sees the emptied file, not a stale unlinked copy.
    assert_eq!(handle.store_state().unwrap(), FfiStoreState::Empty);
    assert!(handle.pending_changes().unwrap().is_empty());
    assert_eq!(handle.meta("token".into()).unwrap(), None);
    // A new account in the same file is what the handle then syncs.
    let created = create_account_with_kdf(fx.path.clone(), PASSWORD.into(), FAST).unwrap();
    assert_eq!(handle.store_state().unwrap(), FfiStoreState::Account);
    assert!(!handle.pending_changes().unwrap().is_empty());
    created.session.lock();
}

#[test]
fn reset_store_for_recovery_drops_the_pin_and_lets_an_account_be_created() {
    let fx = fixture();
    let handle = open_sync_store(fx.path.clone()).unwrap();
    // A readable account is never wiped by the recovery path.
    assert!(matches!(
        reset_store_for_recovery(fx.path.clone()),
        Err(OnePassError::InvalidInput { .. })
    ));
    fx.session.lock();
    {
        use onepass_core::store::{RecordKind, RecordStore};
        let mut store = onepass_core::sync::SyncStore::open(Path::new(&fx.path)).unwrap();
        let id = store.list(RecordKind::AccountParams).unwrap()[0].id;
        store.delete(RecordKind::AccountParams, id).unwrap();
    }
    assert_eq!(
        store_state(fx.path.clone()).unwrap(),
        FfiStoreState::PinnedButMissing
    );
    handle.set_meta("remote.token".into(), vec![1]).unwrap();
    reset_store_for_recovery(fx.path.clone()).unwrap();
    // The pin is gone with everything else: the store is empty again.
    assert_eq!(store_state(fx.path.clone()).unwrap(), FfiStoreState::Empty);
    assert_eq!(handle.store_state().unwrap(), FfiStoreState::Empty);
    assert_eq!(handle.meta("remote.token".into()).unwrap(), None);
    assert_eq!(handle.account_id().unwrap(), None);
    let created = create_account_with_kdf(fx.path.clone(), PASSWORD.into(), FAST).unwrap();
    assert_eq!(handle.store_state().unwrap(), FfiStoreState::Account);
    assert_eq!(
        handle.account_id().unwrap(),
        Some(created.account_id.clone())
    );
    created.session.lock();
}

#[test]
fn ignored_deletions_are_listed_and_cleared() {
    let fx = fixture();
    let handle = open_sync_store(fx.path.clone()).unwrap();
    let account_id = fx.session.account_id();
    // Push everything so the account rows are in `base`.
    for change in handle.pending_changes().unwrap() {
        handle
            .mark_pushed(change.kind, change.id, change.version, Some(vec![1]))
            .unwrap();
    }
    assert!(handle.ignored_deletions().unwrap().is_empty());
    for kind in [1u8, 2] {
        handle
            .stage_remote(FfiRemoteRecord {
                kind,
                id: account_id.clone(),
                version: 1,
                data: None,
                server_meta: None,
            })
            .unwrap();
    }
    handle.commit_remote().unwrap();
    let log = handle.ignored_deletions().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!((log[0].kind, log[1].kind), (1, 2));
    assert!(log.iter().all(|e| e.id == account_id && e.at > 0));
    handle.clear_ignored_deletions().unwrap();
    assert!(handle.ignored_deletions().unwrap().is_empty());
    // The log is out of reach of the handle's own meta keys.
    handle
        .set_meta("ignored_deletions".into(), vec![0])
        .unwrap();
    assert!(handle.ignored_deletions().unwrap().is_empty());
    fx.session.lock();
}

// ---- security hardening: epochs, sync health, export, byte secrets ------

const BACKUP_PASSPHRASE: &str = "orbite-velours-cascade-lanterne-92";

/// A server as the app's sync coordinator sees it: the last pushed version
/// of every record (`None`: deleted).
type Server = std::collections::BTreeMap<(u8, String), (u64, Option<Vec<u8>>)>;

fn push(handle: &SyncStoreHandle, server: &mut Server) {
    for c in handle.pending_changes().unwrap() {
        server.insert((c.kind, c.id.clone()), (c.version, c.data.clone()));
        handle.mark_pushed(c.kind, c.id, c.version, None).unwrap();
    }
}

fn pull(handle: &SyncStoreHandle, server: &Server) {
    for ((kind, id), (version, data)) in server {
        handle
            .stage_remote(FfiRemoteRecord {
                kind: *kind,
                id: id.clone(),
                version: *version,
                data: data.clone(),
                server_meta: None,
            })
            .unwrap();
    }
    handle.commit_remote().unwrap();
}

/// A device in sync with its server, then a login saved and pushed, then
/// the server gone back to the state before the login (its manifest
/// rewound, the login's record deleted). Returns the server before the
/// rollback, the rolled back one, and the handle.
fn rolled_back_server(fx: &Fixture) -> (Server, Server, Arc<SyncStoreHandle>) {
    let handle = open_sync_store(fx.path.clone()).unwrap();
    let mut server = Server::new();
    push(&handle, &mut server);
    pull(&handle, &server);
    let old = server.clone();
    saved_login(fx, "pw-rollback");
    push(&handle, &mut server);
    pull(&handle, &server);
    let mut rolled = old.clone();
    for ((kind, id), (version, _)) in &server {
        if !old.contains_key(&(*kind, id.clone())) {
            rolled.insert((*kind, id.clone()), (version + 1, None));
        }
    }
    pull(&handle, &rolled);
    (server, rolled, handle)
}

fn health_of(fx: &Fixture) -> FfiHealthState {
    let health = fx.session.sync_health().unwrap();
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].vault_id, fx.vault_id);
    health[0].state.clone()
}

fn titles(fx: &Fixture) -> Vec<String> {
    fx.session
        .item_summaries()
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect()
}

/// Full sync rounds (push, fetch, end of round) against an honest server
/// until the vault is `Ok`; fails on an alert or after 10 rounds.
fn sync_rounds_until_ok(fx: &Fixture, handle: &SyncStoreHandle, server: &mut Server) {
    for round in 0..10 {
        push(handle, server);
        pull(handle, server);
        fx.session.rebase_all().unwrap();
        fx.session.note_sync_round(1_700_000_000 + round).unwrap();
        match health_of(fx) {
            FfiHealthState::Ok => return,
            FfiHealthState::Alert { kind } => panic!("alert {kind}"),
            FfiHealthState::ServerBehind { .. } => {}
        }
    }
    panic!("still behind after 10 rounds");
}

#[test]
fn issue_restore_epoch_counts_up_and_is_remembered() {
    let fx = fixture();
    assert_eq!(fx.session.restore_epoch(), None);
    assert_eq!(
        fx.session
            .issue_restore_epoch(FfiEpochReason::Restore)
            .unwrap(),
        1
    );
    assert_eq!(fx.session.restore_epoch(), Some(1));
    assert_eq!(
        fx.session
            .issue_restore_epoch(FfiEpochReason::Restore)
            .unwrap(),
        2
    );
    // The epoch record waits for the push, with the vault's manifest.
    let handle = open_sync_store(fx.path.clone()).unwrap();
    assert!(
        handle
            .pending_changes()
            .unwrap()
            .iter()
            .any(|c| c.kind == 7)
    );
    fx.session.lock();
    let again =
        unlock_with_password(fx.path.clone(), PASSWORD.into(), fx.secret_key.clone()).unwrap();
    assert_eq!(again.session.restore_epoch(), Some(2));
    assert_eq!(again.session.restore_epoch(), Some(2));
    again.session.lock();
    assert_eq!(again.session.restore_epoch(), None);
    assert_eq!(
        again
            .session
            .issue_restore_epoch(FfiEpochReason::Restore)
            .unwrap_err(),
        OnePassError::Locked
    );
}

#[test]
fn sync_health_lists_every_vault_ok_and_note_sync_round_keeps_it() {
    let fx = fixture();
    assert_eq!(health_of(&fx), FfiHealthState::Ok);
    let second = fx
        .session
        .create_vault(FfiVaultMeta {
            name: "Famille".into(),
            icon: "folder".into(),
            color: "#336699".into(),
            travel_safe: true,
            mcp_access: false,
        })
        .unwrap();
    let health = fx.session.sync_health().unwrap();
    assert_eq!(health.len(), 2);
    assert!(health.iter().all(|h| h.state == FfiHealthState::Ok));
    assert!(health.iter().any(|h| h.vault_id == second.id));
    let mut ids: Vec<String> = health.iter().map(|h| h.vault_id.clone()).collect();
    ids.sort();
    assert_eq!(
        ids,
        health
            .iter()
            .map(|h| h.vault_id.clone())
            .collect::<Vec<_>>()
    );
    fx.session.note_sync_round(1_700_000_000).unwrap();
    assert!(
        fx.session
            .sync_health()
            .unwrap()
            .iter()
            .all(|h| h.state == FfiHealthState::Ok)
    );
}

#[test]
fn server_rollback_is_server_behind_then_counted_by_rounds() {
    let fx = fixture();
    let (_, _, _handle) = rolled_back_server(&fx);
    // The device serves its own copy: the login is still there.
    assert!(titles(&fx).contains(&"Exemple".to_string()));
    assert!(matches!(
        health_of(&fx),
        FfiHealthState::ServerBehind { .. }
    ));
    fx.session.note_sync_round(1_700_000_000).unwrap();
    assert_eq!(
        health_of(&fx),
        FfiHealthState::ServerBehind {
            since: 1_700_000_000,
            rounds: 1
        }
    );
}

#[test]
fn keep_this_device_after_a_server_rollback_issues_an_epoch_and_heals() {
    let fx = fixture();
    let (_, mut rolled, handle) = rolled_back_server(&fx);
    assert!(titles(&fx).contains(&"Exemple".to_string()));
    assert!(matches!(
        health_of(&fx),
        FfiHealthState::ServerBehind { .. }
    ));
    let epoch = fx.session.keep_this_device().unwrap();
    assert_eq!(epoch, 1);
    assert_eq!(fx.session.restore_epoch(), Some(1));
    // The copy goes to the server, which serves it back: the vault is `Ok`
    // again after a few clean rounds (never an alert on the way).
    sync_rounds_until_ok(&fx, &handle, &mut rolled);
    assert!(titles(&fx).contains(&"Exemple".to_string()));
    assert!(handle.pending_changes().unwrap().is_empty());
}

#[test]
fn take_server_after_a_server_rollback_drops_the_local_copy() {
    let fx = fixture();
    let (_, mut rolled, handle) = rolled_back_server(&fx);
    assert!(titles(&fx).contains(&"Exemple".to_string()));
    assert!(matches!(
        health_of(&fx),
        FfiHealthState::ServerBehind { .. }
    ));
    let epoch = fx.session.take_server().unwrap();
    assert_eq!(epoch, 1);
    assert_eq!(fx.session.restore_epoch(), Some(1));
    assert!(!titles(&fx).contains(&"Exemple".to_string()));
    sync_rounds_until_ok(&fx, &handle, &mut rolled);
    assert!(!titles(&fx).contains(&"Exemple".to_string()));
}

#[test]
fn rebase_with_report_reports_nothing_on_a_clean_store() {
    let fx = fixture();
    saved_login(&fx, "pw-report");
    let report = fx.session.rebase_with_report().unwrap();
    assert_eq!(
        report,
        FfiRebaseReport {
            rebased: Vec::new(),
            conflict: false,
            error: None,
        }
    );
    assert!(fx.session.rebase_all().unwrap().is_empty());
}

#[test]
fn rebase_with_report_lists_a_rebased_vault() {
    // Device A and its server.
    let fx = fixture();
    let a = open_sync_store(fx.path.clone()).unwrap();
    let mut server = Server::new();
    push(&a, &mut server);
    pull(&a, &server);
    // Device B: a second store filled from the server, then unlocked.
    let dir_b = TempDir::new().unwrap();
    let path_b = db_path(dir_b.path());
    let b = open_sync_store(path_b.clone()).unwrap();
    pull(&b, &server);
    let device_b = unlock_with_password(path_b, PASSWORD.into(), fx.secret_key.clone()).unwrap();
    // B writes and pushes; A writes offline, then fetches B's write.
    let mut item = device_b
        .session
        .new_item(fx.vault_id.clone(), FfiItemType::Login, "Depuis B".into())
        .unwrap();
    set_username(&mut item, "camille@exemple.fr");
    set_password(&mut item, "pw-device-b");
    device_b.session.save_item(item).unwrap();
    push(&b, &mut server);
    saved_login(&fx, "pw-device-a");
    pull(&a, &server);

    let report = fx.session.rebase_with_report().unwrap();
    assert_eq!(
        report,
        FfiRebaseReport {
            rebased: vec![fx.vault_id.clone()],
            conflict: false,
            error: None,
        }
    );
    let mut seen = titles(&fx);
    seen.sort();
    assert_eq!(seen, vec!["Depuis B".to_string(), "Exemple".to_string()]);
}

fn export_fast(fx: &Fixture, passphrase: &str) -> Result<Vec<u8>, OnePassError> {
    fx.session
        .export_encrypted_backup_with_kdf(passphrase.as_bytes().to_vec(), FAST)
}

#[test]
fn export_encrypted_backup_opens_with_the_passphrase_and_the_account() {
    use onepass_core::archive::{self, ArchiveKind, Unlock};
    let fx = fixture();
    let saved = saved_login(&fx, "pw-export");
    let bytes = export_fast(&fx, BACKUP_PASSPHRASE).unwrap();

    let info = archive::inspect(&bytes).unwrap();
    assert_eq!(info.kind, ArchiveKind::Backup);
    assert!(info.passphrase && info.signed);
    assert_eq!(
        info.account.map(|a| a.to_string().replace('-', "")),
        Some(fx.session.account_id())
    );

    let check = |contents: archive::Contents| {
        assert_eq!(contents.kind, ArchiveKind::Backup);
        assert_eq!(contents.vaults.len(), 1);
        let items = &contents.vaults[0].items;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, saved.title);
    };
    check(archive::open(&bytes, Unlock::Passphrase(BACKUP_PASSPHRASE)).unwrap());
    assert!(archive::open(&bytes, Unlock::Passphrase("mauvaise-phrase")).is_err());

    let store = onepass_core::sync::SyncStore::open(Path::new(&fx.path)).unwrap();
    let device = store.device_state().unwrap();
    let secret_key = onepass_core::crypto::SecretKey::parse(&fx.secret_key).unwrap();
    let repo =
        onepass_core::repo::Repository::unlock(store, PASSWORD, &secret_key, device).unwrap();
    check(archive::open(&bytes, Unlock::Account(repo.account())).unwrap());
}

#[test]
fn export_encrypted_backup_refuses_weak_or_invalid_passphrases() {
    let fx = fixture();
    let weak = OnePassError::Validation {
        field: "passphrase".into(),
        reason: "too weak".into(),
    };
    // At the production floor: refused before Argon2id runs.
    assert_eq!(
        fx.session
            .export_encrypted_backup(b"azerty".to_vec())
            .unwrap_err(),
        weak
    );
    assert_eq!(
        fx.session
            .export_encrypted_backup(vec![0xff, 0xfe, 0x41])
            .unwrap_err(),
        OnePassError::InvalidInput {
            what: "passphrase".into()
        }
    );
    assert_eq!(export_fast(&fx, "azerty").unwrap_err(), weak);
    let weak_kdf = FfiKdfParams {
        m_kib: 1024,
        t: 1,
        p: 1,
    };
    assert_eq!(
        fx.session
            .export_encrypted_backup_with_kdf(BACKUP_PASSPHRASE.as_bytes().to_vec(), weak_kdf)
            .unwrap_err(),
        OnePassError::InvalidInput {
            what: "kdf params".into()
        }
    );
    fx.session.lock();
    assert_eq!(
        export_fast(&fx, BACKUP_PASSPHRASE).unwrap_err(),
        OnePassError::Locked
    );
}

#[test]
fn byte_variants_match_the_string_versions() {
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path());
    let created =
        create_account_with_kdf_bytes(path.clone(), PASSWORD.as_bytes().to_vec(), FAST).unwrap();
    let account_id = created.account_id.clone();
    created.session.lock();

    let by_string =
        unlock_with_password(path.clone(), PASSWORD.into(), created.secret_key.clone()).unwrap();
    by_string.session.lock();
    let by_bytes = unlock_with_password_bytes(
        path.clone(),
        PASSWORD.as_bytes().to_vec(),
        created.secret_key.as_bytes().to_vec(),
    )
    .unwrap();
    assert_eq!(by_bytes.auk, by_string.auk);
    assert_eq!(by_bytes.session.account_id(), account_id);
    by_bytes.session.lock();

    let verified = verify_password_bytes(
        path.clone(),
        PASSWORD.as_bytes().to_vec(),
        created.secret_key.as_bytes().to_vec(),
    )
    .unwrap();
    assert_eq!(
        verified,
        verify_password(path.clone(), PASSWORD.into(), created.secret_key.clone()).unwrap()
    );

    // Same errors as the String versions.
    assert_eq!(
        unlock_with_password_bytes(
            path.clone(),
            b"mauvais".to_vec(),
            created.secret_key.as_bytes().to_vec()
        )
        .err(),
        Some(OnePassError::WrongPassword)
    );
    assert_eq!(
        verify_password_bytes(
            path.clone(),
            b"mauvais".to_vec(),
            created.secret_key.as_bytes().to_vec()
        ),
        Err(OnePassError::WrongPassword)
    );
    assert_eq!(
        create_account_with_kdf_bytes(path.clone(), b"autre".to_vec(), FAST)
            .err()
            .unwrap(),
        OnePassError::InvalidInput {
            what: "account exists".into()
        }
    );
    assert_eq!(
        create_account_bytes(path.clone(), b"autre".to_vec())
            .err()
            .unwrap(),
        OnePassError::InvalidInput {
            what: "account exists".into()
        }
    );
}

#[test]
fn byte_variants_refuse_invalid_utf8() {
    let fx = fixture();
    fx.session.lock();
    let bad = vec![0xc3, 0x28];
    let password = OnePassError::InvalidInput {
        what: "password".into(),
    };
    // A non-ASCII typed Secret Key gets the same error.
    let key_err = normalize_secret_key("é".into()).unwrap_err();
    assert_eq!(
        key_err,
        OnePassError::InvalidInput {
            what: "secret key checksum".into()
        }
    );
    assert_eq!(
        unlock_with_password_bytes(
            fx.path.clone(),
            bad.clone(),
            fx.secret_key.clone().into_bytes()
        )
        .err(),
        Some(password.clone())
    );
    assert_eq!(
        unlock_with_password_bytes(fx.path.clone(), PASSWORD.as_bytes().to_vec(), bad.clone())
            .err(),
        Some(key_err.clone())
    );
    assert_eq!(
        verify_password_bytes(
            fx.path.clone(),
            bad.clone(),
            fx.secret_key.clone().into_bytes()
        ),
        Err(password.clone())
    );
    assert_eq!(
        verify_password_bytes(fx.path.clone(), PASSWORD.as_bytes().to_vec(), bad.clone()),
        Err(key_err)
    );
    let dir = TempDir::new().unwrap();
    assert_eq!(
        create_account_bytes(db_path(dir.path()), bad.clone()).err(),
        Some(password.clone())
    );
    assert_eq!(
        create_account_with_kdf_bytes(db_path(dir.path()), bad, FAST).err(),
        Some(password)
    );
    assert!(!has_account(db_path(dir.path())).unwrap());
}

#[test]
fn keep_needed_and_reset_sync_health() {
    let fx = fixture();
    assert!(!fx.session.keep_needed().unwrap());
    // The server went back: keeping this device's copy is useful.
    let (_, _, _handle) = rolled_back_server(&fx);
    assert!(titles(&fx).contains(&"Exemple".to_string()));
    assert!(matches!(
        health_of(&fx),
        FfiHealthState::ServerBehind { .. }
    ));
    assert!(fx.session.keep_needed().unwrap());
    // Forgetting the health discards nothing: the copy is still served
    // (and queued again for the server), the next rounds recount.
    fx.session.reset_sync_health().unwrap();
    assert_eq!(health_of(&fx), FfiHealthState::Ok);
    assert!(titles(&fx).contains(&"Exemple".to_string()));
    fx.session.lock();
    assert_eq!(fx.session.keep_needed(), Err(OnePassError::Locked));
    assert_eq!(fx.session.reset_sync_health(), Err(OnePassError::Locked));
}

#[test]
fn import_items_into_vault_with_new_ids_and_folder_tags() {
    let fx = fixture();
    let csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
        Personal,1,login,Mail,,,0,https://mail.example.com,alice,Pw-Invented-1,\n\
        ,0,note,Memo,Invented body,,0,,,,\n"
        .to_vec();
    let format = detect_import_format("export.csv".into(), csv.clone()).unwrap();
    assert_eq!(format, "bitwarden-csv");
    let preview = preview_import(format.clone(), csv.clone()).unwrap();
    assert_eq!(preview.items, 2);

    let done = fx
        .session
        .import_items(format.clone(), csv.clone(), fx.vault_id.clone(), vec![])
        .unwrap();
    assert_eq!(done.items, 2);
    let mail_first = fx
        .session
        .item_summaries()
        .unwrap()
        .into_iter()
        .find(|s| s.title == "Mail")
        .unwrap();
    assert_eq!(mail_first.tags, vec!["Personal".to_owned()]);
    assert!(mail_first.favorite);

    // The same file again: Mail is an exact duplicate (skipped unless asked
    // otherwise), the note has nothing to match on and is added again.
    let preview = fx
        .session
        .preview_import_into(format.clone(), csv.clone(), fx.vault_id.clone())
        .unwrap();
    assert_eq!(preview.duplicates.len(), 1);
    let d = &preview.duplicates[0];
    assert_eq!((d.index, d.exact), (0, true));
    assert_eq!(
        (d.suggested, d.choice),
        (FfiImportChoice::Skip, FfiImportChoice::Skip)
    );
    assert_eq!(d.existing.id, mail_first.id);
    assert_eq!(d.incoming.title, "Mail");
    assert_eq!(d.signals, vec![FfiDuplicateSignal::SameLogin]);
    assert_eq!((preview.skipped_duplicates, preview.added), (1, 1));
    let again = fx
        .session
        .import_items(format.clone(), csv.clone(), fx.vault_id.clone(), vec![])
        .unwrap();
    assert_eq!((again.skipped_duplicates, again.added), (1, 1));
    let all = fx.session.item_summaries().unwrap();
    assert_eq!(
        all.len(),
        3,
        "a second import never overwrites nor doubles Mail"
    );
    assert_eq!(all.iter().filter(|s| s.title == "Mail").count(), 1);

    // Imported anyway: a separate copy, never folded.
    let anyway = fx
        .session
        .import_items(
            format,
            csv,
            fx.vault_id.clone(),
            vec![FfiImportDecision {
                index: 0,
                choice: FfiImportChoice::Import,
            }],
        )
        .unwrap();
    assert_eq!(anyway.separate, 1);
    let all = fx.session.item_summaries().unwrap();
    let mail: Vec<_> = all.iter().filter(|s| s.title == "Mail").collect();
    assert_eq!(mail.len(), 2);
    assert_ne!(mail[0].id, mail[1].id);
    assert!(mail.iter().all(|s| s.vault_id == fx.vault_id));
    // The "not a duplicate" marker is hidden like every reserved tag.
    assert!(
        mail.iter()
            .all(|s| s.tags.iter().all(|t| !t.starts_with("onepass:")))
    );
}

#[test]
fn import_merges_a_near_duplicate_into_the_vault_item() {
    let fx = fixture();
    let first =
        b"name,url,username,password\nShop,https://shop-invented.com,bob,Pw-Invented-1\n".to_vec();
    fx.session
        .import_items("chrome-csv".into(), first, fx.vault_id.clone(), vec![])
        .unwrap();
    let shop = fx.session.item_summaries().unwrap().remove(0);
    let changed = b"name,url,username,password\nShop,https://www.shop-invented.com/account,bob,Pw-Invented-2\n".to_vec();
    let preview = fx
        .session
        .preview_import_into("chrome-csv".into(), changed.clone(), fx.vault_id.clone())
        .unwrap();
    let d = &preview.duplicates[0];
    assert!(!d.exact);
    assert_eq!(d.choice, FfiImportChoice::Merge);
    assert!(d.differences.contains(&FfiDuplicateAspect::Password));
    assert!(d.differences.contains(&FfiDuplicateAspect::Websites));
    assert_eq!(preview.merged, 1);

    // Skip writes nothing.
    let skipped = fx
        .session
        .import_items(
            "chrome-csv".into(),
            changed.clone(),
            fx.vault_id.clone(),
            vec![FfiImportDecision {
                index: 0,
                choice: FfiImportChoice::Skip,
            }],
        )
        .unwrap();
    assert_eq!((skipped.skipped_duplicates, skipped.added), (1, 0));
    let same = fx
        .session
        .item(fx.vault_id.clone(), shop.id.clone())
        .unwrap();
    assert_eq!(same.urls.len(), 1);

    // Merge (the suggestion): same item, both addresses, no password lost.
    let merged = fx
        .session
        .import_items("chrome-csv".into(), changed, fx.vault_id.clone(), vec![])
        .unwrap();
    assert_eq!((merged.merged, merged.added), (1, 0));
    let all = fx.session.item_summaries().unwrap();
    assert_eq!(all.len(), 1, "merged, not added");
    let item = fx
        .session
        .item(fx.vault_id.clone(), shop.id.clone())
        .unwrap();
    assert_eq!(item.urls.len(), 2);
    let password = |item: &onepass_ffi::FfiItem| {
        item.sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .find_map(|f| match (&f.id[..], &f.value) {
                ("password", FfiFieldValue::Password { value }) => Some(value.clone()),
                _ => None,
            })
            .unwrap()
    };
    let current = password(&item);
    let history: Vec<String> = fx
        .session
        .password_history(fx.vault_id.clone(), shop.id.clone())
        .unwrap()
        .into_iter()
        .map(|h| h.value)
        .collect();
    let mut all_pw = history;
    all_pw.push(current);
    assert!(all_pw.contains(&"Pw-Invented-1".to_owned()));
    assert!(all_pw.contains(&"Pw-Invented-2".to_owned()));
}

/// A 1PUX export holding `data` as its `export.data`.
fn pux(data: &str) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file("export.data", zip::write::SimpleFileOptions::default())
        .unwrap();
    w.write_all(data.as_bytes()).unwrap();
    w.finish().unwrap().into_inner()
}

const PUX_DATA: &str = r#"{"accounts":[{"vaults":[{"attrs":{"name":"Personal"},"items":[
  {"uuid":"app1","createdAt":1700000200,"updatedAt":1700000300,"categoryUuid":"001",
   "overview":{"title":"Notes app","url":"https://notes.example.com"},
   "details":{"sections":[{"fields":[{"title":"Se connecter avec","id":"sso",
     "value":{"ssoLogin":{"item":{"itemUuid":"acct1","vaultUuid":"v1"},"provider":"apple"}}}]}]}},
  {"uuid":"acct1","createdAt":1700000000,"updatedAt":1700000100,"categoryUuid":"001",
   "overview":{"title":"Apple ID","url":"https://appleid.example.com"},
   "details":{"loginFields":[{"value":"someone@example.com","designation":"username"},
     {"value":"Pw-Invented-1","designation":"password"}]}}]}]}]}"#;

#[test]
fn reimport_1pux_updates_instead_of_duplicating() {
    let fx = fixture();
    let bytes = pux(PUX_DATA);
    let format = detect_import_format("export.1pux".into(), bytes.clone()).unwrap();
    assert_eq!(format, "1pux");
    let before = fx.session.item_summaries().unwrap().len();

    let preview = fx
        .session
        .preview_import_into(format.clone(), bytes.clone(), fx.vault_id.clone())
        .unwrap();
    assert_eq!((preview.items, preview.updated), (2, 0));
    let done = fx
        .session
        .import_items(format.clone(), bytes.clone(), fx.vault_id.clone(), vec![])
        .unwrap();
    assert_eq!((done.items, done.updated), (2, 0));
    assert_eq!((done.added, done.fixed, done.unchanged), (2, 0, 0));
    let first = fx.session.item_summaries().unwrap();
    // The import source is a reserved tag: never shown.
    assert!(
        first
            .iter()
            .all(|s| s.tags.iter().all(|t| !t.starts_with("onepass:")))
    );
    assert_eq!(first.len(), before + 2);

    // "Sign in with" points at the account item, by its final id.
    let account = first.iter().find(|s| s.title == "Apple ID").unwrap();
    let app = first.iter().find(|s| s.title == "Notes app").unwrap();
    assert_eq!(app.sign_in_provider.as_deref(), Some("apple"));
    let full = fx
        .session
        .item(app.vault_id.clone(), app.id.clone())
        .unwrap();
    assert_eq!(
        full.login_methods,
        vec![FfiLoginMethod::Provider {
            provider: "apple".into(),
            account_item_id: account.id.clone(),
            relay_email: None,
        }]
    );

    // The same export again: both items are updated in place, none added.
    let preview = fx
        .session
        .preview_import_into(format.clone(), bytes.clone(), fx.vault_id.clone())
        .unwrap();
    assert_eq!((preview.items, preview.updated), (2, 2));
    assert_eq!(preview.unchanged, 2);
    let again = fx
        .session
        .import_items(format, bytes, fx.vault_id.clone(), vec![])
        .unwrap();
    assert_eq!((again.items, again.updated), (2, 2));
    assert_eq!((again.added, again.fixed, again.unchanged), (0, 0, 2));
    let second = fx.session.item_summaries().unwrap();
    assert_eq!(second.len(), before + 2, "a re-import never duplicates");
    let ids = |list: &[FfiItemSummary]| {
        let mut v: Vec<_> = list.iter().map(|s| s.id.clone()).collect();
        v.sort();
        v
    };
    assert_eq!(ids(&first), ids(&second));
    let full = fx
        .session
        .item(app.vault_id.clone(), app.id.clone())
        .unwrap();
    assert!(matches!(
        &full.login_methods[..],
        [FfiLoginMethod::Provider { account_item_id, .. }] if *account_item_id == account.id
    ));
}

#[test]
fn reimport_1pux_turns_an_older_broken_note_back_into_its_login() {
    let fx = fixture();
    // What the importer before 2026-10-28 left for "Notes app": a secure
    // note with the site and the source vault as a tag, no source id.
    let mut note = fx
        .session
        .new_item(
            fx.vault_id.clone(),
            FfiItemType::SecureNote,
            "Notes app".into(),
        )
        .unwrap();
    for f in note.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "content" {
            f.value = FfiFieldValue::Text {
                value: "{\"ssoLogin\":\"apple\"}".into(),
            };
        }
    }
    note.urls = vec![FfiUrl {
        label: String::new(),
        url: "https://notes.example.com".into(),
        rule: FfiMatchRule::Domain,
        primary: true,
    }];
    note.tags = vec!["Personal".into(), "mine".into()];
    note.favorite = true;
    let note = fx.session.save_item(note).unwrap();

    let bytes = pux(PUX_DATA);
    let preview = fx
        .session
        .preview_import_into("1pux".into(), bytes.clone(), fx.vault_id.clone())
        .unwrap();
    assert_eq!(
        (
            preview.added,
            preview.converted,
            preview.fixed,
            preview.archived_duplicates
        ),
        (1, 1, 0, 0),
        "dry run"
    );
    let done = fx
        .session
        .import_items("1pux".into(), bytes.clone(), fx.vault_id.clone(), vec![])
        .unwrap();
    assert_eq!((done.added, done.converted), (1, 1));

    let all = fx.session.item_summaries().unwrap();
    let live: Vec<_> = all.iter().filter(|s| !s.archived).collect();
    assert_eq!(live.len(), 2, "the login and its account, no duplicate");
    let app = fx
        .session
        .item(fx.vault_id.clone(), note.id.clone())
        .unwrap();
    assert_eq!(app.item_type, FfiItemType::Login, "same id, now a login");
    assert!(app.favorite);
    assert!(app.tags.contains(&"mine".to_owned()));
    assert!(app.tags.iter().all(|t| !t.starts_with("onepass:")));
    assert!(
        matches!(&app.login_methods[..], [FfiLoginMethod::Provider { provider, .. }] if provider == "apple")
    );
    // The old note is kept, archived, never deleted.
    let archived: Vec<_> = all.iter().filter(|s| s.archived).collect();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0].item_type, FfiItemType::SecureNote);
    assert_ne!(archived[0].id, note.id);

    let again = fx
        .session
        .import_items("1pux".into(), bytes, fx.vault_id.clone(), vec![])
        .unwrap();
    assert_eq!(
        (again.added, again.converted, again.fixed, again.unchanged),
        (0, 0, 0, 2)
    );
    assert_eq!(fx.session.item_summaries().unwrap().len(), all.len());
}

#[test]
fn import_into_unknown_vault_writes_nothing() {
    let fx = fixture();
    let csv = b"name,url,username,password\nA,https://a.example.com,u,p\n".to_vec();
    let other = "0".repeat(32);
    assert_eq!(
        fx.session
            .import_items("chrome-csv".into(), csv, other, vec![]),
        Err(OnePassError::NotFound)
    );
    assert!(fx.session.item_summaries().unwrap().is_empty());
}

#[test]
fn attachment_add_read_remove_through_the_session() {
    let fx = fixture();
    let item = saved_login(&fx, "Mot-de-passe-Atlas-7");
    let pdf = b"%PDF-1.7 facture fictive".to_vec();
    let with = fx
        .session
        .add_attachment(
            fx.vault_id.clone(),
            item.id.clone(),
            "facture.pdf".into(),
            "application/pdf".into(),
            pdf.clone(),
        )
        .unwrap();
    assert_eq!(with.attachment_count, 1);
    let a = &with.attachments[0];
    assert_eq!(
        (a.name.as_str(), a.size, a.mime.as_str()),
        ("facture.pdf", pdf.len() as u64, "application/pdf")
    );
    assert_eq!(
        fx.session
            .attachment_data(fx.vault_id.clone(), item.id.clone(), a.id.clone())
            .unwrap(),
        pdf
    );
    // An edit from the editor keeps the attachment (the UI never sends it).
    let mut edited = fx
        .session
        .item(fx.vault_id.clone(), item.id.clone())
        .unwrap();
    edited.title = "Atlas renommé".into();
    edited.attachments.clear();
    let saved = fx.session.save_item(edited).unwrap();
    assert_eq!(saved.attachments.len(), 1);
    let without = fx
        .session
        .remove_attachment(fx.vault_id.clone(), item.id.clone(), a.id.clone())
        .unwrap();
    assert!(without.attachments.is_empty());
    assert!(
        fx.session
            .attachment_data(fx.vault_id.clone(), item.id.clone(), a.id.clone())
            .is_err()
    );
}

#[test]
fn custom_icon_set_read_clear_through_the_session() {
    let fx = fixture();
    let item = saved_login(&fx, "Mot-de-passe-Atlas-7");
    assert_eq!(item.custom_icon_id, None);
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend_from_slice(b"icone fictive");
    let with = fx
        .session
        .set_custom_icon(
            fx.vault_id.clone(),
            item.id.clone(),
            "image/png".into(),
            png.clone(),
        )
        .unwrap();
    let icon_id = with.custom_icon_id.clone().expect("icon id");
    assert_eq!(with.attachment_count, 0);
    assert_eq!(
        fx.session
            .custom_icon_data(fx.vault_id.clone(), item.id.clone())
            .unwrap(),
        png
    );
    let listed = fx.session.item_summaries().unwrap();
    assert_eq!(listed[0].custom_icon_id.as_deref(), Some(icon_id.as_str()));
    // An edit from the editor keeps the icon.
    let mut edited = fx
        .session
        .item(fx.vault_id.clone(), item.id.clone())
        .unwrap();
    edited.title = "Atlas renommé".into();
    edited.custom_icon_id = None;
    let saved = fx.session.save_item(edited).unwrap();
    assert_eq!(saved.custom_icon_id.as_deref(), Some(icon_id.as_str()));
    let cleared = fx
        .session
        .clear_custom_icon(fx.vault_id.clone(), item.id.clone())
        .unwrap();
    assert_eq!(cleared.custom_icon_id, None);
    assert!(
        fx.session
            .custom_icon_data(fx.vault_id.clone(), item.id.clone())
            .is_err()
    );
}

#[test]
fn profile_round_trips_and_stays_hidden() {
    let fx = fixture();
    assert_eq!(fx.session.profile().unwrap(), None);
    let set = fx
        .session
        .set_profile("Camille Durand".into(), vec![9; 300])
        .unwrap();
    assert_eq!(set.name, "Camille Durand");
    assert_eq!(fx.session.profile().unwrap(), Some(set));
    assert!(fx.session.item_summaries().unwrap().is_empty());
    assert_eq!(fx.session.vaults().unwrap()[0].item_count, 0);
    assert!(matches!(
        fx.session.set_profile("x".repeat(65), vec![]),
        Err(OnePassError::Validation { .. })
    ));
    // A seed never replaces an existing profile.
    let kept = fx.session.seed_profile("Ancien".into(), vec![]).unwrap();
    assert_eq!(kept.unwrap().name, "Camille Durand");
}

#[test]
fn profile_main_identity_and_card_are_checked_and_kept() {
    let fx = fixture();
    let saved = |kind: FfiItemType, title: &str| {
        let mut item = fx
            .session
            .new_item(fx.vault_id.clone(), kind, title.into())
            .unwrap();
        fill(&mut item);
        fx.session.save_item(item).unwrap()
    };
    let me = saved(FfiItemType::Identity, "Camille");
    let visa = saved(FfiItemType::CreditCard, "Visa");
    let r = |i: &FfiItem| FfiItemRef {
        vault_id: i.vault_id.clone(),
        item_id: i.id.clone(),
    };
    fx.session.set_profile("Camille".into(), vec![1]).unwrap();
    assert!(matches!(
        fx.session.set_profile_main(Some(r(&visa)), None),
        Err(OnePassError::Validation { .. })
    ));
    let p = fx
        .session
        .set_profile_main(Some(r(&me)), Some(r(&visa)))
        .unwrap();
    assert_eq!(
        (p.main_identity, p.main_card),
        (Some(r(&me)), Some(r(&visa)))
    );
    assert_eq!(
        (p.name.as_str(), p.photo.as_slice()),
        ("Camille", &[1u8][..])
    );
    // A name write keeps them.
    let p = fx.session.set_profile("C.".into(), vec![]).unwrap();
    assert_eq!(p.main_card, Some(r(&visa)));
    let p = fx.session.set_profile_main(None, None).unwrap();
    assert_eq!(
        (p.main_identity, p.main_card, p.name.as_str()),
        (None, None, "C.")
    );
}

#[test]
fn app_use_counts_in_the_summary_and_keeps_updated_at() {
    let fx = fixture();
    let item = saved_login(&fx, "Motdepasse-tres-long-42");
    let before = fx.session.item_summaries().unwrap().remove(0);
    assert_eq!((before.uses, before.last_use_at), (0, None));
    let once = fx
        .session
        .note_app_use(item.vault_id.clone(), item.id.clone(), None, String::new())
        .unwrap();
    let twice = fx
        .session
        .note_app_use(item.vault_id.clone(), item.id.clone(), None, String::new())
        .unwrap();
    assert_eq!((once.uses, twice.uses), (1, 2));
    assert!(twice.last_use_at.is_some());
    let listed = fx.session.item_summaries().unwrap().remove(0);
    assert_eq!(listed, twice);
    assert_eq!(listed.updated_at, before.updated_at);
    // No site to forget.
    assert!(fx.session.known_usage_sites(Vec::new()).unwrap().is_empty());
}

#[test]
fn seed_profile_publishes_when_none() {
    let fx = fixture();
    let seeded = fx
        .session
        .seed_profile("Camille".into(), vec![1, 2])
        .unwrap()
        .unwrap();
    assert_eq!(
        (seeded.name.as_str(), seeded.photo.as_slice()),
        ("Camille", &[1u8, 2][..])
    );
    assert_eq!(seeded.updated_at, 0);
}

#[test]
fn card_summary_carries_last4_never_the_number() {
    let fx = fixture();
    let mut card = fx
        .session
        .new_item(
            fx.vault_id.clone(),
            FfiItemType::CreditCard,
            "Amex Platinum".into(),
        )
        .unwrap();
    fill(&mut card);
    for f in card.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "number" {
            f.value = text("3782 822463 10005");
        }
    }
    fx.session.save_item(card).unwrap();
    let mut note = fx
        .session
        .new_item(fx.vault_id.clone(), FfiItemType::SecureNote, "Note".into())
        .unwrap();
    fill(&mut note);
    fx.session.save_item(note).unwrap();

    let summaries = fx.session.item_summaries().unwrap();
    let card = summaries
        .iter()
        .find(|s| s.item_type == FfiItemType::CreditCard)
        .unwrap();
    assert_eq!(card.card_last4.as_deref(), Some("0005"));
    assert_eq!(card.card_brand.as_deref(), Some("amex"));
    let shown = format!("{card:?}");
    assert!(!shown.contains("378282246310005"), "{shown}");
    assert!(!shown.contains("822463"), "{shown}");
    let note = summaries
        .iter()
        .find(|s| s.item_type == FfiItemType::SecureNote)
        .unwrap();
    assert_eq!(note.card_last4, None);
}

#[test]
fn passport_summary_carries_its_issuing_country() {
    let fx = fixture();
    let mut pass = fx
        .session
        .new_item(
            fx.vault_id.clone(),
            FfiItemType::Passport,
            "Passeport".into(),
        )
        .unwrap();
    fill(&mut pass);
    for f in pass.sections.iter_mut().flat_map(|s| s.fields.iter_mut()) {
        if f.id == "issuing_country" {
            f.value = text("FRA");
        }
    }
    fx.session.save_item(pass).unwrap();
    let mut note = fx
        .session
        .new_item(fx.vault_id.clone(), FfiItemType::SecureNote, "Note".into())
        .unwrap();
    fill(&mut note);
    fx.session.save_item(note).unwrap();

    let summaries = fx.session.item_summaries().unwrap();
    let pass = summaries
        .iter()
        .find(|s| s.item_type == FfiItemType::Passport)
        .unwrap();
    assert_eq!(pass.issuing_country.as_deref(), Some("FRA"));
    let note = summaries
        .iter()
        .find(|s| s.item_type == FfiItemType::SecureNote)
        .unwrap();
    assert_eq!(note.issuing_country, None);
}

// ---- key-use log (app and AutoFill) ----------------------------------------

mod key_use {
    use super::*;

    fn app_use(fx: &Fixture, item: &FfiItem, action: FfiKeyUseAction, field: &str) {
        fx.session
            .note_app_use(
                item.vault_id.clone(),
                item.id.clone(),
                Some(action),
                field.into(),
            )
            .unwrap();
    }

    fn uses(fx: &Fixture, item: &FfiItem) -> Vec<FfiKeyUse> {
        fx.session
            .item_key_uses(item.vault_id.clone(), item.id.clone())
            .unwrap()
    }

    #[test]
    fn note_app_use_records_copied_with_field() {
        let fx = fixture();
        let item = saved_login(&fx, "Motdepasse-tres-long-42");
        app_use(&fx, &item, FfiKeyUseAction::Copied, "password");
        let log = uses(&fx, &item);
        assert_eq!(log.len(), 1, "{log:?}");
        let u = &log[0];
        assert_eq!(
            (
                u.channel,
                u.action,
                u.client.as_str(),
                u.field.as_str(),
                u.count
            ),
            (
                FfiKeyUseChannel::App,
                FfiKeyUseAction::Copied,
                "OnePass",
                "password",
                1
            )
        );
        assert!(u.first_at > 0 && u.first_at == u.last_at);
        // Never a value.
        assert!(!format!("{log:?}").contains("Motdepasse"));
        // A website opened counts as an app use, not a key use.
        let s = fx
            .session
            .note_app_use(item.vault_id.clone(), item.id.clone(), None, String::new())
            .unwrap();
        assert_eq!(s.uses, 2);
        assert_eq!(uses(&fx, &item).len(), 1);
    }

    #[test]
    fn app_key_use_of_a_reveal_leaves_the_use_counter() {
        let fx = fixture();
        let item = saved_login(&fx, "Motdepasse-tres-long-42");
        let before = fx.session.item_summaries().unwrap().remove(0);
        assert!(
            fx.session
                .record_app_key_use(
                    item.vault_id.clone(),
                    item.id.clone(),
                    FfiKeyUseAction::Revealed,
                    "password".into(),
                )
                .unwrap()
        );
        let after = fx.session.item_summaries().unwrap().remove(0);
        assert_eq!(
            (after.uses, after.last_use_at),
            (before.uses, before.last_use_at)
        );
        let log = uses(&fx, &item);
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(
            (log[0].channel, log[0].action, log[0].field.as_str()),
            (FfiKeyUseChannel::App, FfiKeyUseAction::Revealed, "password")
        );
    }

    #[test]
    fn autofill_fill_records_filled() {
        let fx = fixture();
        let mut item = saved_login(&fx, "Motdepasse-tres-long-42");
        item.urls = vec![FfiUrl {
            label: String::new(),
            url: "https://example.com".into(),
            rule: FfiMatchRule::Domain,
            primary: false,
        }];
        let item = fx.session.save_item(item).unwrap();
        assert!(
            fx.session
                .note_autofill_use(
                    format!("{}:{}", item.vault_id, item.id),
                    "example.com".into(),
                    Vec::new(),
                )
                .unwrap()
        );
        let log = uses(&fx, &item);
        assert_eq!(log.len(), 1, "{log:?}");
        let u = &log[0];
        assert_eq!(
            (
                u.channel,
                u.action,
                u.client.as_str(),
                u.field.as_str(),
                u.count
            ),
            (
                FfiKeyUseChannel::AutoFill,
                FfiKeyUseAction::Filled,
                "",
                "",
                1
            )
        );
    }

    #[test]
    fn item_key_uses_newest_first() {
        let fx = fixture();
        let item = saved_login(&fx, "Motdepasse-tres-long-42");
        let pause = || std::thread::sleep(std::time::Duration::from_millis(1100));
        app_use(&fx, &item, FfiKeyUseAction::Copied, "password");
        pause();
        app_use(&fx, &item, FfiKeyUseAction::Revealed, "password");
        pause();
        app_use(&fx, &item, FfiKeyUseAction::Copied, "username");
        let log = uses(&fx, &item);
        let order: Vec<(FfiKeyUseAction, &str)> =
            log.iter().map(|u| (u.action, u.field.as_str())).collect();
        assert_eq!(
            order,
            [
                (FfiKeyUseAction::Copied, "username"),
                (FfiKeyUseAction::Revealed, "password"),
                (FfiKeyUseAction::Copied, "password"),
            ]
        );
        assert!(log.windows(2).all(|w| w[0].last_at >= w[1].last_at));
    }

    #[test]
    fn clear_key_uses_empties() {
        let fx = fixture();
        let item = saved_login(&fx, "Motdepasse-tres-long-42");
        app_use(&fx, &item, FfiKeyUseAction::Totp, "one-time password");
        assert_eq!(uses(&fx, &item).len(), 1);
        let before = fx.session.item_summaries().unwrap().remove(0);
        fx.session
            .clear_key_uses(item.vault_id.clone(), item.id.clone())
            .unwrap();
        assert!(uses(&fx, &item).is_empty());
        let after = fx.session.item_summaries().unwrap().remove(0);
        assert_eq!(
            (after.uses, after.updated_at),
            (before.uses, before.updated_at)
        );
    }
}

/// The preview counts the passkeys that come with a usable private key; a
/// key that cannot sign is counted under `passkey_unsupported`, never as a
/// passkey (OP-37). The key below is a throwaway P-256 test key.
#[test]
fn preview_counts_usable_passkeys_only() {
    const KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpCI7ScB6Q0aGhvV2LRZyqsyjSMSulOD0bZzTPCDLoduhRANCAARRuxaauY6DfxjDPU3_MV-VnzsXtfU7zSsFmbbP6khJ4MWJXACddTC9k53AZeRS_Dwq92y4HgadJ7NKHEuf3fI1";
    let json = format!(
        r#"{{"accounts":[{{"items":[
        {{"title":"A","credentials":[{{"type":"passkey","credentialId":"AQID","rpId":"a.example","username":"u","userHandle":"CQgH","key":"{KEY}"}}]}},
        {{"title":"B","credentials":[{{"type":"basic-auth","username":"u","password":"p"}},
          {{"type":"passkey","credentialId":"AQIE","rpId":"b.example","username":"u","userHandle":"CQgH","key":"bm90IGEga2V5"}}]}}]}}]}}"#
    );
    let preview = preview_import("cxf".into(), json.into_bytes()).unwrap();
    assert_eq!(preview.items, 2);
    assert_eq!(preview.passkeys, 1);
    assert!(
        preview
            .warnings
            .iter()
            .any(|w| w.code == "passkey_unsupported" && w.count == 1)
    );
}
