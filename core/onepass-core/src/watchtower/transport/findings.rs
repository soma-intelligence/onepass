//! Findings of check 18 `transport` (spec 3.7 and 3.8).

use time::OffsetDateTime;

use super::category::category_of;
use super::history::TransportHistory;
use super::observe::Kex;
use crate::model::{Item, ItemType};
use crate::watchtower::checks::{Check, Detail, Finding, Severity, primary_host, push_with};
use crate::watchtower::sites::{SiteDirectory, has_passkey, has_totp};

/// What the user should do about a classic or newly post-quantum site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advice {
    Passkey,
    Enable2fa,
    Enable2faIfOffered,
    Keep2fa,
    ChangePassword,
}

impl Advice {
    pub fn id(self) -> &'static str {
        match self {
            Advice::Passkey => "passkey",
            Advice::Enable2fa => "enable_2fa",
            Advice::Enable2faIfOffered => "enable_2fa_if_offered",
            Advice::Keep2fa => "keep_2fa",
            Advice::ChangePassword => "change_password",
        }
    }
}

/// When the item's password last changed: its newest history entry, else
/// the item's creation.
fn password_changed_at(item: &Item) -> OffsetDateTime {
    item.password_history
        .iter()
        .map(|e| e.replaced_at)
        .max()
        .unwrap_or(item.created_at)
}

/// One `transport` finding per Login whose primary host the history knows.
pub(crate) fn transport_findings(
    items: &[&Item],
    history: &TransportHistory,
    sites: Option<&SiteDirectory>,
    out: &mut Vec<Finding>,
) {
    for item in items {
        if item.item_type != ItemType::Login {
            continue;
        }
        let Some(host) = primary_host(item) else {
            continue;
        };
        let Some(rec) = history.get(&host) else {
            continue;
        };
        let category = category_of(&host, item);
        let site = sites.and_then(|d| d.lookup(&host)).map(|(_, info)| info);
        let totp = has_totp(item);
        let (advice, severity, state) = match &rec.last.kex {
            Kex::Classic { .. } => {
                if has_passkey(item) {
                    continue;
                }
                let unprotected = if category.is_sensitive() {
                    Severity::High
                } else {
                    Severity::Medium
                };
                if site.is_some_and(|s| s.passkey) {
                    let sev = if totp { Severity::Low } else { unprotected };
                    (Advice::Passkey, sev, "classic")
                } else if totp {
                    (Advice::Keep2fa, Severity::Low, "classic")
                } else if site.is_some_and(|s| s.totp || s.u2f) {
                    (Advice::Enable2fa, unprotected, "classic")
                } else {
                    (Advice::Enable2faIfOffered, unprotected, "classic")
                }
            }
            Kex::Pq { .. } => {
                let Some(since) = rec.pq_since else {
                    continue;
                };
                let since_at = OffsetDateTime::from_unix_timestamp(since)
                    .unwrap_or(OffsetDateTime::UNIX_EPOCH);
                // Compared by day: a change on the move day counts as after.
                if password_changed_at(item).date() >= since_at.date() {
                    continue;
                }
                (Advice::ChangePassword, Severity::Medium, "pq_upgraded")
            }
            Kex::Unknown { .. } => continue,
        };
        let group = match &rec.last.kex {
            Kex::Pq { group } | Kex::Classic { group } => group.clone(),
            Kex::Unknown { .. } => String::new(),
        };
        push_with(
            out,
            item,
            Check::Transport,
            severity,
            Detail::Transport {
                state: state.to_owned(),
                group,
                tls_version: rec.last.tls_version.clone(),
                cert: rec.last.cert_key.as_ref().map(|c| c.label()),
                hsts: rec.last.hsts.is_some(),
                pq_since: rec.pq_since,
                advice: advice.id().to_owned(),
                category: category.id().to_owned(),
                host: host.clone(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Id;
    use crate::model::{
        FieldValue, ItemUrl, MatchRule, PasskeyCredential, PasswordHistoryEntry, new_item,
    };
    use crate::site_pack::{PackSite, PasskeyLevel, SitePack};
    use crate::watchtower::transport::history::tests::{classic, obs, pq};
    use time::macros::datetime;
    use zeroize::Zeroizing;

    const DAY: i64 = 86_400;

    fn login(host: &str) -> Item {
        let mut item = new_item(ItemType::Login, Id::new(), "x");
        item.created_at = datetime!(2026-01-01 00:00 UTC);
        item.urls = vec![ItemUrl {
            label: String::new(),
            url: format!("https://{host}/"),
            rule: MatchRule::Domain,
            primary: true,
        }];
        item
    }

    fn with_totp(mut item: Item) -> Item {
        item.field_mut("totp").unwrap().value = FieldValue::Otp(Zeroizing::new(
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
        ));
        item
    }

    fn with_passkey(mut item: Item) -> Item {
        item.field_mut("passkeys").unwrap().value = FieldValue::Passkey(PasskeyCredential {
            rp_id: "github.com".into(),
            user_name: "alice".into(),
            user_handle: vec![1, 2, 3],
            credential_id: vec![4, 5, 6],
            private_key: Zeroizing::new(vec![7; 32]),
            created_at: datetime!(2026-01-01 0:00 UTC),
        });
        item
    }

    fn history_with(
        host: &str,
        kex: crate::watchtower::transport::observe::Kex,
    ) -> TransportHistory {
        let mut h = TransportHistory::default();
        h.record(obs(host, 0, kex));
        h
    }

    fn dir(host: &str, totp: bool, passkey: bool) -> SiteDirectory {
        let site = PackSite {
            twofa: if totp { vec!["totp".into()] } else { vec![] },
            passkey: passkey.then_some(PasskeyLevel::Signin),
            help: None,
            additional_domains: vec![],
            setup_totp: None,
            setup_passkey: None,
        };
        SiteDirectory::from_site_pack(&SitePack {
            version: 1,
            sites: [(host.to_owned(), site)].into_iter().collect(),
        })
    }

    fn run(item: &Item, h: &TransportHistory, d: Option<&SiteDirectory>) -> Vec<Finding> {
        let mut out = Vec::new();
        transport_findings(&[item], h, d, &mut out);
        out
    }

    fn advice(f: &Finding) -> (&str, &str) {
        match &f.detail {
            Detail::Transport { advice, state, .. } => (advice.as_str(), state.as_str()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn classic_with_passkey_is_clear() {
        let item = with_passkey(login("github.com"));
        assert!(run(&item, &history_with("github.com", classic()), None).is_empty());
    }

    #[test]
    fn classic_site_accepts_passkey() {
        let item = login("github.com");
        let d = dir("github.com", true, true);
        let f = run(&item, &history_with("github.com", classic()), Some(&d));
        assert_eq!(advice(&f[0]), ("passkey", "classic"));
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].check, Check::Transport);
    }

    #[test]
    fn classic_no_2fa_site_supports() {
        let item = login("github.com");
        let d = dir("github.com", true, false);
        let f = run(&item, &history_with("github.com", classic()), Some(&d));
        assert_eq!(advice(&f[0]), ("enable_2fa", "classic"));
    }

    #[test]
    fn classic_no_2fa_unknown_support() {
        let item = login("github.com");
        let f = run(&item, &history_with("github.com", classic()), None);
        assert_eq!(advice(&f[0]), ("enable_2fa_if_offered", "classic"));
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn classic_with_2fa_is_low() {
        let item = with_totp(login("github.com"));
        let f = run(&item, &history_with("github.com", classic()), None);
        assert_eq!(advice(&f[0]), ("keep_2fa", "classic"));
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn severity_by_category() {
        let bank = login("www.credit-agricole.fr");
        let f = run(
            &bank,
            &history_with("www.credit-agricole.fr", classic()),
            None,
        );
        assert_eq!(f[0].severity, Severity::High);
        match &f[0].detail {
            Detail::Transport { category, .. } => assert_eq!(category, "bank"),
            other => panic!("{other:?}"),
        }
        let other = login("github.com");
        let f = run(&other, &history_with("github.com", classic()), None);
        assert_eq!(f[0].severity, Severity::Medium);
    }

    fn upgraded(host: &str, since: i64) -> TransportHistory {
        let mut h = TransportHistory::default();
        h.record(obs(host, since - 10 * DAY, classic()));
        h.record(obs(host, since, pq()));
        h
    }

    #[test]
    fn pq_upgraded_changed_before() {
        let since = datetime!(2026-12-03 10:00 UTC).unix_timestamp();
        let item = login("bank.example");
        let f = run(&item, &upgraded("bank.example", since), None);
        assert_eq!(advice(&f[0]), ("change_password", "pq_upgraded"));
        assert_eq!(f[0].severity, Severity::Medium);
        match &f[0].detail {
            Detail::Transport { pq_since, .. } => assert_eq!(*pq_since, Some(since)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn changed_after_pq_since_is_clear() {
        let since = datetime!(2026-12-03 10:00 UTC).unix_timestamp();
        let h = upgraded("bank.example", since);
        let mut item = login("bank.example");
        // Changed the same day, a few hours before the probe: clear.
        item.password_history = vec![PasswordHistoryEntry {
            value: "old".to_owned().into(),
            replaced_at: datetime!(2026-12-03 08:00 UTC),
        }];
        assert!(run(&item, &h, None).is_empty());
        // Changed the day before: finding.
        item.password_history[0].replaced_at = datetime!(2026-12-02 08:00 UTC);
        assert_eq!(run(&item, &h, None).len(), 1);
        // No history, created after the move: clear.
        let mut fresh = login("bank.example");
        fresh.created_at = datetime!(2026-12-04 00:00 UTC);
        assert!(run(&fresh, &h, None).is_empty());
    }

    #[test]
    fn pq_without_transition_is_clear() {
        let item = login("cloudflare.com");
        assert!(run(&item, &history_with("cloudflare.com", pq()), None).is_empty());
    }

    #[test]
    fn unknown_is_clear() {
        let item = login("x.com");
        let unknown = crate::watchtower::transport::observe::Kex::Unknown {
            reason: "timeout".into(),
        };
        assert!(run(&item, &history_with("x.com", unknown), None).is_empty());
    }

    #[test]
    fn primary_host_only() {
        let mut item = login("a.com");
        item.urls.push(ItemUrl {
            label: String::new(),
            url: "https://b.com/".into(),
            rule: MatchRule::Domain,
            primary: false,
        });
        assert!(run(&item, &history_with("b.com", classic()), None).is_empty());
        assert_eq!(run(&item, &history_with("a.com", classic()), None).len(), 1);
    }

    #[test]
    fn excluded_item_is_clear() {
        let mut item = login("github.com");
        item.watchtower_exclusions.push("transport".into());
        assert!(run(&item, &history_with("github.com", classic()), None).is_empty());
    }

    #[test]
    fn other_types_are_skipped() {
        let mut note = login("github.com");
        note.item_type = ItemType::SecureNote;
        assert!(run(&note, &history_with("github.com", classic()), None).is_empty());
    }
}
