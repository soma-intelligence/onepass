//! How much a site matters for the transport check (spec 3.8): banks,
//! email, health and government first. From a bundled list of registrable
//! domains, the item type, then keywords in the host.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Serialize;

use crate::model::{Item, ItemType};

/// `data/site-categories.json`: `{"bank": [...], "email": [...], ...}`.
const CATEGORIES_JSON: &[u8] = include_bytes!("../../../../../data/site-categories.json");

/// Order is importance: `Bank` sorts first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Bank,
    Email,
    Health,
    Government,
    Other,
}

impl Category {
    pub fn id(self) -> &'static str {
        match self {
            Category::Bank => "bank",
            Category::Email => "email",
            Category::Health => "health",
            Category::Government => "government",
            Category::Other => "other",
        }
    }

    /// Bank, email and health: a classic site there without 2FA is `High`.
    pub fn is_sensitive(self) -> bool {
        matches!(self, Category::Bank | Category::Email | Category::Health)
    }

    fn from_key(key: &str) -> Option<Category> {
        match key {
            "bank" => Some(Category::Bank),
            "email" => Some(Category::Email),
            "health" => Some(Category::Health),
            "government" => Some(Category::Government),
            _ => None,
        }
    }
}

/// Keywords searched in the host, in this order.
const KEYWORDS: [(&str, Category); 13] = [
    ("bank", Category::Bank),
    ("banque", Category::Bank),
    ("credit", Category::Bank),
    ("mail", Category::Email),
    ("health", Category::Health),
    ("sante", Category::Health),
    ("clinic", Category::Health),
    ("hopital", Category::Health),
    ("hospital", Category::Health),
    ("pharma", Category::Health),
    ("impots", Category::Government),
    ("gouv", Category::Government),
    ("gov", Category::Government),
];

fn table() -> &'static BTreeMap<String, Category> {
    static T: OnceLock<BTreeMap<String, Category>> = OnceLock::new();
    T.get_or_init(|| {
        let lists: BTreeMap<String, Vec<String>> =
            serde_json::from_slice(CATEGORIES_JSON).unwrap_or_default();
        let mut out = BTreeMap::new();
        for (key, domains) in lists {
            if let Some(cat) = Category::from_key(&key) {
                for d in domains {
                    out.entry(d).or_insert(cat);
                }
            }
        }
        out
    })
}

/// Category of `host` (as from `host_of`) for `item`.
pub fn category_of(host: &str, item: &Item) -> Category {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // The host itself, then each parent domain down to its eTLD+1, so a
    // listed subdomain (`mabanque.bnpparibas`) and a listed parent both match.
    let registrable = psl::domain_str(&host).unwrap_or(&host).to_owned();
    let mut candidate = host.as_str();
    loop {
        if let Some(cat) = table().get(candidate) {
            return *cat;
        }
        if candidate.len() <= registrable.len() {
            break;
        }
        match candidate.split_once('.') {
            Some((_, rest)) => candidate = rest,
            None => break,
        }
    }
    if item.item_type == ItemType::BankAccount {
        return Category::Bank;
    }
    KEYWORDS
        .iter()
        .find(|(k, _)| host.contains(k))
        .map_or(Category::Other, |(_, c)| *c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Id;
    use crate::model::new_item;

    fn login() -> Item {
        new_item(ItemType::Login, Id::new(), "x")
    }

    #[test]
    fn categories_file_valid() {
        let lists: BTreeMap<String, Vec<String>> = serde_json::from_slice(CATEGORIES_JSON).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        let mut total = 0;
        let no_domain: Vec<&String> = lists
            .values()
            .flatten()
            .filter(|d| psl::domain_str(d).is_none())
            .collect();
        assert!(no_domain.is_empty(), "public suffixes: {no_domain:?}");
        for (key, domains) in &lists {
            assert!(Category::from_key(key).is_some(), "{key}");
            for d in domains {
                assert_eq!(d, &d.to_ascii_lowercase(), "{d}");
                assert!(seen.insert(d.clone()), "{d} listed twice");
                total += 1;
            }
            let mut sorted = domains.clone();
            sorted.sort();
            assert_eq!(&sorted, domains, "{key} sorted");
        }
        assert!((400..=700).contains(&total), "{total}");
    }

    #[test]
    fn category_rules() {
        let item = login();
        assert_eq!(category_of("www.bnpparibas.fr", &item), Category::Bank);
        assert_eq!(category_of("mabanque.bnpparibas", &item), Category::Bank);
        assert_eq!(category_of("accounts.google.com", &item), Category::Email);
        assert_eq!(category_of("www.doctolib.fr", &item), Category::Health);
        assert_eq!(
            category_of("www.impots.gouv.fr", &item),
            Category::Government
        );
        let bank = new_item(ItemType::BankAccount, Id::new(), "b");
        assert_eq!(category_of("example.com", &bank), Category::Bank);
        assert_eq!(category_of("mail.example.org", &item), Category::Email);
        assert_eq!(category_of("sante.example.fr", &item), Category::Health);
        assert_eq!(
            category_of("portail.gouv.example", &item),
            Category::Government
        );
        assert_eq!(category_of("github.com", &item), Category::Other);
        assert!(Category::Bank < Category::Email && Category::Health < Category::Other);
        assert!(Category::Health.is_sensitive() && !Category::Government.is_sensitive());
    }
}
