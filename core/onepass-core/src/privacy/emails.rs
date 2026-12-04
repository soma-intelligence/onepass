//! The email addresses found in the vault: what the person may choose to check for breaches.
//! Nothing here leaves the device; the app sends one address only after the person picks it.

use std::collections::BTreeMap;

use crate::model::{FieldValue, Item, ItemType, LoginMethod};

/// Longest address accepted (RFC 5321 path limit).
pub const MAX_EMAIL_LEN: usize = 254;

/// One distinct address of the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEmail {
    /// Trimmed and lowercased.
    pub address: String,
    /// How many live items use it.
    pub items: u32,
    /// A relay address of a "Sign in with" provider (Hide My Email and the like).
    pub relay: bool,
}

/// The address trimmed and lowercased, `None` when it is not a plain `local@domain.tld`: one
/// `@`, a local part of 1 to 64 printable characters, a domain of at least two labels, no
/// space, quote or angle bracket, 254 characters at most.
pub fn normalize(raw: &str) -> Option<String> {
    let s = raw.trim().to_lowercase();
    if s.is_empty() || s.len() > MAX_EMAIL_LEN {
        return None;
    }
    let (local, domain) = s.split_once('@')?;
    if local.is_empty() || local.len() > 64 || domain.contains('@') {
        return None;
    }
    let bad = |c: char| c.is_whitespace() || c.is_control() || "\"<>()[],;:\\".contains(c);
    if s.chars().any(bad) {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2
        || labels
            .iter()
            .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return None;
    }
    Some(s)
}

fn field_text<'a>(item: &'a Item, id: &str) -> Option<&'a str> {
    match &item.field(id)?.value {
        FieldValue::Email(s) | FieldValue::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

/// The distinct addresses of the live items: the `email` field of Logins and Identities, a
/// Login `username` that is an address, and the relay address of provider logins. Trashed
/// items and the hidden system items (profile, privacy tracker) are skipped. Most used first,
/// then by address.
pub fn vault_emails(items: &[Item]) -> Vec<VaultEmail> {
    let mut found: BTreeMap<String, (u32, bool)> = BTreeMap::new();
    for item in items {
        if item.trashed_at.is_some() || item.is_hidden_system() {
            continue;
        }
        let mut mine: BTreeMap<String, bool> = BTreeMap::new();
        if matches!(item.item_type, ItemType::Login | ItemType::Identity) {
            for id in ["email", "username"] {
                if id == "username" && item.item_type != ItemType::Login {
                    continue;
                }
                if let Some(a) = field_text(item, id).and_then(normalize) {
                    mine.entry(a).or_insert(false);
                }
            }
        }
        for m in &item.login_methods {
            if let LoginMethod::Provider {
                relay_email: Some(r),
                ..
            } = m
                && let Some(a) = normalize(r)
            {
                mine.insert(a, true);
            }
        }
        for (a, relay) in mine {
            let e = found.entry(a).or_insert((0, false));
            e.0 += 1;
            e.1 |= relay;
        }
    }
    let mut out: Vec<VaultEmail> = found
        .into_iter()
        .map(|(address, (items, relay))| VaultEmail {
            address,
            items,
            relay,
        })
        .collect();
    out.sort_by(|a, b| {
        b.items
            .cmp(&a.items)
            .then_with(|| a.address.cmp(&b.address))
    });
    out
}
