//! Over-sharing (spec 9): which personal data the person's fills gave each site, and which of
//! it a site of that kind should not need. Roles only, never a value. The store is device-local
//! and sealed (`repo::oversharing`); this module holds the model and the report.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::site_of;
use crate::fill_plan::context::FieldRole;
use crate::fill_plan::intent::Intent;
use crate::model::{Item, ItemType};
use crate::watchtower::host::host_of;
use crate::{Error, Id, Result};

pub const STORE_VERSION: u32 = 1;
/// Most sites remembered; the least recently filled go first.
pub const MAX_SITES: usize = 500;
/// Most items remembered per site.
pub const MAX_ITEMS_PER_SITE: usize = 8;
/// An entry not filled again for this long is dropped.
pub const TTL_DAYS: i64 = 365;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sensitivity {
    Low,
    Medium,
    High,
}

/// The sensitivity of a personal role; `None` for a role that is no personal data the view
/// tracks (passwords, usernames, one-time codes, the card security code, "remember me").
pub fn sensitivity(role: FieldRole) -> Option<Sensitivity> {
    use FieldRole::*;
    Some(match role {
        PassportNumber
        | PassportIssueDate
        | PassportExpiry
        | PassportIssuingCountry
        | LicenseNumber
        | LicenseIssueDate
        | LicenseExpiry
        | LicenseIssuingCountry
        | Bday
        | BirthPlace
        | BirthCountry
        | Nationality
        | CcNumber
        | VatNumber
        | CompanyId => Sensitivity::High,
        AddressLine1 | AddressLine2 | City | PostalCode | Region | Country | Tel | Sex
        | BirthName | CcExp | CcExpMonth | CcExpYear | CcName => Sensitivity::Medium,
        GivenName | FamilyName | FullName | AdditionalName | HonorificPrefix | Email
        | Organization | JobTitle | Department | LoyaltyNumber | Website => Sensitivity::Low,
        Username | CurrentPassword | NewPassword | ConfirmPassword | Otp | CcCsc | RememberMe
        | Unknown => return None,
    })
}

/// Whether a fill of `intent` calls for `role`: card data on a checkout, a postal address on
/// a checkout or an address form. Other high roles are never "needed" in this version.
pub fn needed(role: FieldRole, intents: &BTreeSet<String>) -> bool {
    let has = |i: Intent| intents.contains(&name(&i));
    if role.is_card() {
        return has(Intent::Checkout);
    }
    matches!(
        role,
        FieldRole::AddressLine1
            | FieldRole::AddressLine2
            | FieldRole::City
            | FieldRole::PostalCode
            | FieldRole::Region
            | FieldRole::Country
    ) && (has(Intent::Checkout) || has(Intent::Address))
}

/// The serde name of a role or intent (`given_name`, `checkout`).
pub fn name<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

fn role_of(name: &str) -> Option<FieldRole> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedEntry {
    pub item_id: Id,
    pub roles: BTreeSet<String>,
    pub intents: BTreeSet<String>,
    pub first_at: i64,
    pub last_at: i64,
    pub count: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedStore {
    pub version: u32,
    /// Registrable domain -> entries, most recent first.
    pub sites: BTreeMap<String, Vec<SharedEntry>>,
    /// `site role` pairs the person dismissed.
    pub dismissed: BTreeSet<String>,
}

impl SharedStore {
    pub fn decode(bytes: &[u8]) -> Result<SharedStore> {
        let s: SharedStore =
            serde_json::from_slice(bytes).map_err(|_| Error::InvalidFormat("shared fields"))?;
        if s.version > STORE_VERSION {
            return Err(Error::InvalidFormat("shared fields store is newer"));
        }
        Ok(s)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| Error::InvalidFormat("shared fields"))
    }

    /// Notes that `item` gave `roles` to `site` (any host: its registrable domain is kept) at
    /// `at` (Unix seconds). Only personal roles are kept; `false` when none was.
    pub fn record(
        &mut self,
        site: &str,
        item: Id,
        roles: &[FieldRole],
        intent: Intent,
        at: i64,
    ) -> bool {
        let kept: BTreeSet<String> = roles
            .iter()
            .filter(|r| sensitivity(**r).is_some())
            .map(name)
            .collect();
        let site = site_of(site);
        if kept.is_empty() || site.is_empty() || site.contains(':') {
            return false;
        }
        self.version = STORE_VERSION;
        let entries = self.sites.entry(site).or_default();
        match entries.iter_mut().find(|e| e.item_id == item) {
            Some(e) => {
                e.roles.extend(kept);
                e.intents.insert(name(&intent));
                e.last_at = e.last_at.max(at);
                e.count = e.count.saturating_add(1);
            }
            None => entries.push(SharedEntry {
                item_id: item,
                roles: kept,
                intents: BTreeSet::from([name(&intent)]),
                first_at: at,
                last_at: at,
                count: 1,
            }),
        }
        entries.sort_by_key(|e| std::cmp::Reverse(e.last_at));
        entries.truncate(MAX_ITEMS_PER_SITE);
        self.prune(at);
        true
    }

    /// Drops entries past the TTL and the least recently filled sites past the cap.
    pub fn prune(&mut self, now: i64) {
        let oldest = now - TTL_DAYS * 86_400;
        for entries in self.sites.values_mut() {
            entries.retain(|e| e.last_at >= oldest);
        }
        self.sites.retain(|_, e| !e.is_empty());
        if self.sites.len() > MAX_SITES {
            let mut by_age: Vec<(i64, String)> = self
                .sites
                .iter()
                .map(|(s, e)| (e.iter().map(|x| x.last_at).max().unwrap_or(0), s.clone()))
                .collect();
            by_age.sort();
            for (_, s) in by_age.iter().take(self.sites.len() - MAX_SITES) {
                self.sites.remove(s);
            }
        }
        let sites = &self.sites;
        self.dismissed.retain(|d| {
            d.split_once(' ')
                .is_some_and(|(s, _)| sites.contains_key(s))
        });
    }

    pub fn forget(&mut self, site: &str) -> bool {
        let site = site_of(site);
        self.dismissed
            .retain(|d| !d.starts_with(&format!("{site} ")));
        self.sites.remove(&site).is_some()
    }

    pub fn dismiss(&mut self, site: &str, role: FieldRole) {
        self.dismissed
            .insert(format!("{} {}", site_of(site), name(&role)));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleShare {
    pub role: FieldRole,
    pub sensitivity: Sensitivity,
    /// High and not needed by the fills' intents, and not dismissed.
    pub flagged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteReport {
    pub site: String,
    /// The roles given, most sensitive first.
    pub roles: Vec<RoleShare>,
    /// Items whose data was filled there.
    pub filled_by: Vec<Id>,
    /// Live Logins of the site: (vault id, item id).
    pub accounts: Vec<(Id, Id)>,
    pub last_at: i64,
}

impl SiteReport {
    pub fn flagged(&self) -> usize {
        self.roles.iter().filter(|r| r.flagged).count()
    }

    pub fn top(&self) -> Sensitivity {
        self.roles
            .iter()
            .map(|r| r.sensitivity)
            .max()
            .unwrap_or(Sensitivity::Low)
    }
}

/// Sites where the person has an account (a live Login of that site) and that received
/// personal data: flagged first, then the most sensitive, then the most recent.
pub fn report(store: &SharedStore, items: &[Item]) -> Vec<SiteReport> {
    let mut logins: BTreeMap<String, Vec<(Id, Id)>> = BTreeMap::new();
    for i in items {
        if i.item_type != ItemType::Login || i.trashed_at.is_some() || i.is_hidden_system() {
            continue;
        }
        let sites: BTreeSet<String> = i
            .urls
            .iter()
            .filter_map(|u| host_of(&u.url))
            .map(|h| site_of(&h))
            .collect();
        for s in sites {
            logins.entry(s).or_default().push((i.vault_id, i.id));
        }
    }
    let mut out: Vec<SiteReport> = store
        .sites
        .iter()
        .filter_map(|(site, entries)| {
            let accounts = logins.get(site)?.clone();
            let intents: BTreeSet<String> = entries
                .iter()
                .flat_map(|e| e.intents.iter().cloned())
                .collect();
            let names: BTreeSet<&String> = entries.iter().flat_map(|e| e.roles.iter()).collect();
            let mut roles: Vec<RoleShare> = names
                .into_iter()
                .filter_map(|n| role_of(n))
                .filter_map(|role| {
                    let s = sensitivity(role)?;
                    let dismissed = store.dismissed.contains(&format!("{site} {}", name(&role)));
                    Some(RoleShare {
                        role,
                        sensitivity: s,
                        flagged: s == Sensitivity::High && !needed(role, &intents) && !dismissed,
                    })
                })
                .collect();
            roles.sort_by(|a, b| {
                b.flagged
                    .cmp(&a.flagged)
                    .then_with(|| b.sensitivity.cmp(&a.sensitivity))
                    .then_with(|| name(&a.role).cmp(&name(&b.role)))
            });
            Some(SiteReport {
                site: site.clone(),
                roles,
                filled_by: entries.iter().map(|e| e.item_id).collect(),
                accounts,
                last_at: entries.iter().map(|e| e.last_at).max().unwrap_or(0),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.flagged()
            .cmp(&a.flagged())
            .then_with(|| b.top().cmp(&a.top()))
            .then_with(|| b.last_at.cmp(&a.last_at))
            .then_with(|| a.site.cmp(&b.site))
    });
    out
}
