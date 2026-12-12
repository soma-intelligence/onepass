//! The answer of the privacy service to an email breach check (data from Have I Been Pwned,
//! CC BY 4.0: every screen that shows it credits and links haveibeenpwned.com) and what the app
//! shows from it: a severity per breach and the vault items of the breached site.

use serde::Deserialize;

use super::site_of;
use crate::Id;
use crate::model::{Item, ItemType};
use crate::watchtower::host::host_of;
use crate::{Error, Result};

/// Largest answer read (HIBP's largest accounts list a few hundred breaches).
pub const MAX_ANSWER_BYTES: usize = 2 * 1024 * 1024;
/// Most breaches kept from one answer.
pub const MAX_BREACHES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Breach {
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub breach_date: String,
    #[serde(default)]
    pub added_date: String,
    #[serde(default)]
    pub pwn_count: u64,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub is_verified: bool,
    #[serde(default)]
    pub is_fabricated: bool,
    #[serde(default)]
    pub is_spam_list: bool,
    #[serde(default)]
    pub description: String,
}

/// What the service answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckAnswer {
    /// Checked at `checked_at` (Unix seconds); empty when the address is in no public breach.
    Ok {
        checked_at: i64,
        breaches: Vec<Breach>,
    },
    /// The service is at its HIBP rate limit: ask again after `retry_after` seconds.
    Pending { retry_after: u32 },
}

#[derive(Deserialize)]
struct Raw {
    status: String,
    #[serde(default)]
    checked_at: i64,
    #[serde(default)]
    retry_after: u32,
    #[serde(default)]
    breaches: Vec<Breach>,
}

/// Parses the JSON answer of `POST /v1/emails/check`.
pub fn parse_answer(json: &[u8]) -> Result<CheckAnswer> {
    if json.len() > MAX_ANSWER_BYTES {
        return Err(Error::InvalidFormat("breach answer too large"));
    }
    let raw: Raw =
        serde_json::from_slice(json).map_err(|_| Error::InvalidFormat("breach answer"))?;
    match raw.status.as_str() {
        "ok" => {
            let mut breaches = raw.breaches;
            breaches.truncate(MAX_BREACHES);
            Ok(CheckAnswer::Ok {
                checked_at: raw.checked_at,
                breaches,
            })
        }
        "pending" => Ok(CheckAnswer::Pending {
            retry_after: raw.retry_after.clamp(1, 3600),
        }),
        _ => Err(Error::InvalidFormat("breach answer status")),
    }
}

const SECRET_CLASSES: &[&str] = &[
    "Passwords",
    "Password hints",
    "Security questions and answers",
    "Auth tokens",
    "Credit cards",
    "Bank account numbers",
    "Partial credit card data",
    "Government issued IDs",
    "Passport numbers",
    "Social security numbers",
];

/// High when passwords leaked, medium for other secrets or identity documents, low for spam
/// lists, fabricated breaches and the rest.
pub fn severity(b: &Breach) -> Severity {
    if b.is_spam_list || b.is_fabricated {
        return Severity::Low;
    }
    if b.data_classes.iter().any(|c| c == "Passwords") {
        Severity::High
    } else if b
        .data_classes
        .iter()
        .any(|c| SECRET_CLASSES.contains(&c.as_str()))
    {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// One breach as the app shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachFinding {
    pub breach: Breach,
    pub severity: Severity,
    /// Whether the advice is "change the password of this site".
    pub change_password: bool,
    /// Live Logins of the breached site: (vault id, item id).
    pub items: Vec<(Id, Id)>,
}

/// The findings of an answer, most severe first, then the most recently added.
pub fn report(breaches: &[Breach], items: &[Item]) -> Vec<BreachFinding> {
    let mut out: Vec<BreachFinding> = breaches
        .iter()
        .map(|b| {
            let site = (!b.domain.trim().is_empty()).then(|| site_of(&b.domain));
            let matched = site.map_or_else(Vec::new, |site| {
                items
                    .iter()
                    .filter(|i| {
                        i.item_type == ItemType::Login
                            && i.trashed_at.is_none()
                            && !i.is_hidden_system()
                            && i.urls
                                .iter()
                                .filter_map(|u| host_of(&u.url))
                                .any(|h| site_of(&h) == site)
                    })
                    .map(|i| (i.vault_id, i.id))
                    .collect()
            });
            let severity = severity(b);
            BreachFinding {
                change_password: b.data_classes.iter().any(|c| c == "Passwords"),
                breach: b.clone(),
                severity,
                items: matched,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.breach.added_date.cmp(&a.breach.added_date))
            .then_with(|| a.breach.name.cmp(&b.breach.name))
    });
    out
}
