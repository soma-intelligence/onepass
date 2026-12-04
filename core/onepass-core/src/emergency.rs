//! The emergency sheet (spec 2026-12-04, OP-40): the items tagged
//! `onepass:emergency`, each with only the fields its owner marked
//! (`onepass:emergency-field:<id>`).
//!
//! The sheet is a view of the unlocked vault. It is shown in the app and,
//! through the sealed companion payload, on the unlocked Apple Watch; never
//! on a lock screen, in a widget or in a notification.
//!
//! Never shown, even when a mark names them: passkeys, SSH keys, files,
//! item links, locations and one-time code seeds. Secret values (password,
//! concealed, recovery phrase) come out as `Concealed`: the reader masks
//! them until a tap.

use zeroize::Zeroizing;

use crate::companion::{self, CompanionEntry, CompanionField, CompanionFieldKind};
use crate::model::{FieldValue, Item};
use crate::repo::Repository;
use crate::store::RecordStore;
use crate::{Id, Result};

/// At most this many entries on the sheet in the app.
pub const MAX_SHEET_ENTRIES: usize = 200;
/// At most this many entries on the Watch.
pub const MAX_WATCH_ENTRIES: usize = 20;

/// True when a field of this value can ever be on the sheet (or in a share
/// link): text-like values, secrets, barcodes and addresses. Kinds that are
/// useless to a reader or dangerous to copy are refused.
pub fn is_showable(v: &FieldValue) -> bool {
    !matches!(
        v,
        FieldValue::Passkey(_)
            | FieldValue::SshKey(_)
            | FieldValue::File(_)
            | FieldValue::ItemLink(_)
            | FieldValue::Location(_)
            | FieldValue::Otp(_)
            | FieldValue::Empty
    )
}

/// The value as display text and how to show it, or `None` for an empty or
/// refused value.
pub fn shown_value(v: &FieldValue) -> Option<(Zeroizing<String>, CompanionFieldKind)> {
    if !is_showable(v) {
        return None;
    }
    let out = match v {
        FieldValue::Concealed(s) | FieldValue::Password(s) | FieldValue::Mnemonic(s) => {
            (s.clone(), CompanionFieldKind::Concealed)
        }
        FieldValue::Barcode { value, format } => (
            Zeroizing::new(value.clone()),
            CompanionFieldKind::Barcode(*format),
        ),
        FieldValue::Address(a) => {
            let parts = [
                a.line1.as_str(),
                a.line2.as_str(),
                &format!("{} {}", a.postal_code, a.city),
                a.region.as_str(),
                a.country.as_str(),
            ];
            let text = parts
                .iter()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            (Zeroizing::new(text), CompanionFieldKind::Text)
        }
        FieldValue::Money {
            minor_units,
            currency,
        } => {
            let sign = if *minor_units < 0 { "-" } else { "" };
            let abs = minor_units.unsigned_abs();
            (
                Zeroizing::new(format!("{sign}{}.{:02} {currency}", abs / 100, abs % 100)),
                CompanionFieldKind::Text,
            )
        }
        other => (companion::value_text(other)?, CompanionFieldKind::Text),
    };
    (!out.0.trim().is_empty()).then_some(out)
}

/// The marked, showable, filled fields of `item`, in section order, with
/// their labels. A field longer than `max_value` bytes is left out.
pub fn marked_fields(item: &Item, max_value: usize) -> Vec<CompanionField> {
    let marks = item.emergency_fields();
    select_fields(item, &marks, max_value)
}

/// The fields of `item` whose ids are in `ids` (showable and filled), in
/// section order. Used by the sheet and by share links.
pub fn select_fields(item: &Item, ids: &[String], max_value: usize) -> Vec<CompanionField> {
    let mut out = Vec::new();
    for field in item.sections.iter().flat_map(|s| s.fields.iter()) {
        if !ids.iter().any(|id| *id == field.id) {
            continue;
        }
        // A field id appears once on the sheet even if two sections reuse it.
        if out
            .iter()
            .any(|f: &(String, CompanionField)| f.0 == field.id)
        {
            continue;
        }
        let Some((value, kind)) = shown_value(&field.value) else {
            continue;
        };
        if value.len() > max_value {
            continue;
        }
        out.push((
            field.id.clone(),
            CompanionField {
                label: field.label.clone(),
                value,
                kind,
            },
        ));
    }
    out.into_iter().map(|(_, f)| f).collect()
}

/// The sheet entry of one item: title, subtitle and the marked fields. No
/// one-time code, ever.
pub fn entry(item: &Item) -> CompanionEntry {
    let mut subtitle = item.subtitle();
    if subtitle.len() > companion::MAX_VALUE_BYTES {
        subtitle.clear();
    }
    CompanionEntry {
        item_id: item.id,
        vault_id: item.vault_id,
        item_type: item.item_type,
        title: item.title.clone(),
        subtitle,
        totp: None,
        fields: marked_fields(item, companion::MAX_VALUE_BYTES),
    }
}

/// The emergency sheet: the live emergency items of every vault not in
/// `excluded_vaults` (not trashed, not archived, not behind a reprompt, not
/// behind Travel Mode protection while travelling), sorted by title, at
/// most `max` entries.
pub fn sheet<S: RecordStore>(
    repo: &mut Repository<S>,
    excluded_vaults: &[Id],
    max: usize,
) -> Result<Vec<CompanionEntry>> {
    let items = companion::live_items(repo, excluded_vaults, Item::is_emergency)?;
    Ok(items.iter().take(max).map(entry).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Address, BarcodeFormat, ItemType, new_item};

    fn item_with(fields: &[(&str, FieldValue)]) -> Item {
        let mut it = new_item(ItemType::AccessCode, Id::new(), "Maison");
        for (id, v) in fields {
            let f = it.field_mut(id).unwrap_or_else(|| panic!("field {id}"));
            f.value = v.clone();
        }
        it
    }

    #[test]
    fn only_marked_fields_in_section_order() {
        let mut it = item_with(&[
            ("code", FieldValue::Concealed(Zeroizing::new("1234".into()))),
            (
                "alarm_code",
                FieldValue::Concealed(Zeroizing::new("9876".into())),
            ),
            ("instructions", FieldValue::Text("Porte bleue".into())),
        ]);
        it.set_emergency(true);
        it.set_emergency_fields(&["instructions".into(), "alarm_code".into()]);
        let e = entry(&it);
        let got: Vec<_> = e
            .fields
            .iter()
            .map(|f| (f.value.as_str().to_owned(), f.kind))
            .collect();
        // Section order (alarm code before instructions), the unmarked code left out.
        assert_eq!(
            got,
            vec![
                ("9876".to_string(), CompanionFieldKind::Concealed),
                ("Porte bleue".to_string(), CompanionFieldKind::Text),
            ]
        );
        assert!(e.totp.is_none());
    }

    #[test]
    fn no_mark_means_title_only() {
        let mut it = item_with(&[("code", FieldValue::Concealed(Zeroizing::new("1".into())))]);
        it.set_emergency(true);
        let e = entry(&it);
        assert_eq!(e.title, "Maison");
        assert!(e.fields.is_empty());
    }

    #[test]
    fn missing_empty_and_refused_marks_are_skipped() {
        let mut it = item_with(&[("instructions", FieldValue::Text("   ".into()))]);
        it.set_emergency_fields(&["instructions".into(), "nope".into()]);
        assert!(marked_fields(&it, 1024).is_empty());
        assert!(!is_showable(&FieldValue::Otp(Zeroizing::new("x".into()))));
        assert!(!is_showable(&FieldValue::ItemLink(Id::new())));
        assert!(!is_showable(&FieldValue::Empty));
        assert!(is_showable(&FieldValue::Text("x".into())));
    }

    #[test]
    fn long_values_are_left_out() {
        let mut it = item_with(&[("instructions", FieldValue::Text("x".repeat(30)))]);
        it.set_emergency_fields(&["instructions".into()]);
        assert!(marked_fields(&it, 10).is_empty());
        assert_eq!(marked_fields(&it, 30).len(), 1);
    }

    #[test]
    fn shown_values_cover_secrets_barcodes_addresses_money() {
        let (v, k) = shown_value(&FieldValue::Mnemonic(Zeroizing::new("a b c".into()))).unwrap();
        assert_eq!((v.as_str(), k), ("a b c", CompanionFieldKind::Concealed));
        let (v, k) = shown_value(&FieldValue::Barcode {
            value: "123".into(),
            format: BarcodeFormat::Qr,
        })
        .unwrap();
        assert_eq!(
            (v.as_str(), k),
            ("123", CompanionFieldKind::Barcode(BarcodeFormat::Qr))
        );
        let (v, _) = shown_value(&FieldValue::Address(Address {
            line1: "1 rue Haute".into(),
            line2: String::new(),
            city: "Lyon".into(),
            postal_code: "69001".into(),
            region: String::new(),
            country: "France".into(),
        }))
        .unwrap();
        assert_eq!(v.as_str(), "1 rue Haute\n69001 Lyon\nFrance");
        let (v, _) = shown_value(&FieldValue::Money {
            minor_units: -1205,
            currency: "EUR".into(),
        })
        .unwrap();
        assert_eq!(v.as_str(), "-12.05 EUR");
    }
}
