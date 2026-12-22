//! Environment of a browser profile: which account, e-mail domain and vault
//! the user chooses there, on any site. It orders the logins of a site this
//! profile knows nothing about yet: a profile where the work account is
//! always chosen offers the work account first on a new site.
//!
//! Order only: the bonus goes to `Candidate::hint`, never to the score that
//! sets the confidence of a plan. Same half-life and same `n / (n + 1)`
//! trust as `fill_plan::learned`: one choice is enough to lean, five give
//! most of the weight. Built from the device's own history for one request
//! and dropped with it: nothing here is stored, logged or sent.

use std::collections::BTreeMap;

use time::OffsetDateTime;

use super::learned::{Tally, decay};
use crate::autofill_history::{AutofillEvent, ClientContext, expired};
use crate::id::Id;

/// Most bonus from the account (`weights::ENVIRONMENT_MAX` is the sum).
pub const ACCOUNT_MAX: f64 = 30.0;
/// Most bonus from the account's e-mail domain.
pub const DOMAIN_MAX: f64 = 20.0;
/// Most bonus from the vault.
pub const VAULT_MAX: f64 = 10.0;

/// Longest e-mail address (RFC 5321).
const MAX_ADDRESS: usize = 254;

/// What two logins can share. No `Debug`: it holds an address.
#[derive(Clone, PartialEq, Eq)]
pub struct Traits {
    pub vault: Id,
    /// The username, lower case, when it is an e-mail address.
    pub account: Option<String>,
    /// The domain of `account`.
    pub domain: Option<String>,
}

impl Traits {
    pub fn of(vault: Id, username: Option<&str>) -> Traits {
        let account = username.and_then(address);
        let domain = account
            .as_deref()
            .and_then(|a| a.rsplit_once('@'))
            .map(|(_, d)| d.to_owned());
        Traits {
            vault,
            account,
            domain,
        }
    }
}

/// `s` trimmed and in lower case, when it reads as an e-mail address: one
/// `@`, a name before it, a dotted domain after it, no space.
fn address(s: &str) -> Option<String> {
    let s = s.trim();
    if s.len() > MAX_ADDRESS || s.contains(char::is_whitespace) {
        return None;
    }
    let (name, domain) = s.split_once('@')?;
    let dotted = domain
        .split_once('.')
        .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty());
    (!name.is_empty() && dotted && !domain.contains('@')).then(|| s.to_lowercase())
}

/// Decayed share of each account, domain and vault among the choices of one
/// browser profile.
#[derive(Default)]
pub struct Environment {
    accounts: Tally<String>,
    domains: Tally<String>,
    vaults: Tally<Id>,
}

impl Environment {
    /// From the choices of every site (`events`), those made in `client`.
    /// `traits` names what an item is; an item it does not know (deleted,
    /// in a vault that is not open) counts for nothing. A client without a
    /// profile id has no environment: its choices are those of every profile
    /// of the browser. Expired events are ignored. Pure and deterministic.
    pub fn learn(
        events: &[AutofillEvent],
        client: &ClientContext,
        now: OffsetDateTime,
        traits: impl Fn(Id) -> Option<Traits>,
    ) -> Environment {
        let mut env = Environment::default();
        if client.profile_id.is_none() {
            return env;
        }
        let mut chosen: BTreeMap<Id, f64> = BTreeMap::new();
        for e in events
            .iter()
            .filter(|e| e.is_choice() && e.client.same_context(client) && !expired(e, now))
        {
            if let Some(item) = e.item_id {
                *chosen.entry(item).or_default() += decay(now, e.at);
            }
        }
        for (item, w) in chosen {
            let Some(t) = traits(item) else { continue };
            env.vaults.add(t.vault, w);
            if let Some(a) = t.account {
                env.accounts.add(a, w);
            }
            if let Some(d) = t.domain {
                env.domains.add(d, w);
            }
        }
        env
    }

    /// The bonus of a login with these traits, 0 to
    /// `weights::ENVIRONMENT_MAX`.
    pub fn bonus(&self, t: &Traits) -> i64 {
        let account = t.account.as_ref().map_or(0.0, |a| self.accounts.part(a));
        let domain = t.domain.as_ref().map_or(0.0, |d| self.domains.part(d));
        let sum =
            ACCOUNT_MAX * account + DOMAIN_MAX * domain + VAULT_MAX * self.vaults.part(&t.vault);
        sum.round() as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autofill_history::{AutofillAction, BrowserKind, EventSource, RETENTION_DAYS};
    use crate::fill_plan::weights::ENVIRONMENT_MAX;

    const NOW: i64 = 1_800_000_000;
    const WORK: Id = Id([0xa; 16]);
    const HOME: Id = Id([0xb; 16]);

    fn at(days_ago: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW - days_ago * 86_400).unwrap()
    }

    fn client(profile: &str) -> ClientContext {
        ClientContext {
            browser: BrowserKind::Chrome,
            profile_id: Some(profile.into()),
            profile_name: None,
        }
    }

    fn pick(item: u8, site: &str, c: &ClientContext, days_ago: i64) -> AutofillEvent {
        AutofillEvent {
            at: at(days_ago),
            action: AutofillAction::Picked,
            source: EventSource::Extension,
            site: site.into(),
            item_id: Some(Id([item; 16])),
            rank: None,
            shown: vec![],
            client: c.clone(),
            device_id: None,
        }
    }

    /// Items 1 to 9: the work account; 10 to 19: a colleague's address of
    /// the same domain; 20 to 29: the personal account.
    fn traits(item: Id) -> Option<Traits> {
        match item.0[0] {
            1..=9 => Some(Traits::of(WORK, Some("alex@atlas.dev"))),
            10..=19 => Some(Traits::of(WORK, Some("team@atlas.dev"))),
            20..=29 => Some(Traits::of(HOME, Some("Alex.Perso@example.com"))),
            _ => None,
        }
    }

    fn of(item: u8) -> Traits {
        traits(Id([item; 16])).unwrap()
    }

    #[test]
    fn traits_name_an_address_only() {
        let t = Traits::of(WORK, Some("  Alex@Atlas.DEV "));
        assert!(t.account.as_deref() == Some("alex@atlas.dev"));
        assert!(t.domain.as_deref() == Some("atlas.dev"));
        for not in [
            "alex",
            "@atlas.dev",
            "alex@",
            "alex@localhost",
            "alex@.dev",
            "alex@atlas.",
            "a@b@c.dev",
            "alex martin@atlas.dev",
            "",
        ] {
            let t = Traits::of(WORK, Some(not));
            assert!(t.account.is_none() && t.domain.is_none(), "{not}");
        }
        let long = format!("{}@atlas.dev", "a".repeat(250));
        assert!(Traits::of(WORK, Some(&long)).account.is_none());
        assert!(Traits::of(WORK, None).account.is_none());
    }

    #[test]
    fn no_history_no_bonus() {
        let env = Environment::learn(&[], &client("p"), at(0), traits);
        assert_eq!(env.bonus(&of(1)), 0);
    }

    #[test]
    fn one_choice_leans_and_five_give_most() {
        let c = client("p");
        let one = [pick(1, "a.com", &c, 0)];
        let env = Environment::learn(&one, &c, at(0), traits);
        // Half of 60: `n / (n + 1)` at n = 1.
        assert_eq!(env.bonus(&of(1)), 30);
        assert_eq!(env.bonus(&of(20)), 0);
        let five: Vec<_> = (0..5)
            .map(|i| pick(i + 1, &format!("s{i}.com"), &c, 0))
            .collect();
        let env = Environment::learn(&five, &c, at(0), traits);
        assert_eq!(env.bonus(&of(1)), 50);
        // Never more than the most, whatever the count.
        let many: Vec<_> = (0..500).map(|_| pick(1, "a.com", &c, 0)).collect();
        let env = Environment::learn(&many, &c, at(0), traits);
        assert_eq!(env.bonus(&of(1)), ENVIRONMENT_MAX);
        assert_eq!(
            (ACCOUNT_MAX + DOMAIN_MAX + VAULT_MAX) as i64,
            ENVIRONMENT_MAX
        );
    }

    #[test]
    fn a_shared_domain_or_vault_counts_for_less_than_the_account() {
        let c = client("p");
        let evs = [pick(1, "a.com", &c, 0)];
        let env = Environment::learn(&evs, &c, at(0), traits);
        // Same domain and vault, another address: 10 + 5.
        assert_eq!(env.bonus(&of(10)), 15);
        // Same vault, no address.
        assert_eq!(env.bonus(&Traits::of(WORK, Some("root"))), 5);
        assert_eq!(env.bonus(&Traits::of(HOME, Some("root"))), 0);
    }

    #[test]
    fn a_profile_learns_from_itself_only() {
        let (work, home) = (client("work"), client("home"));
        let evs = [
            pick(1, "a.com", &work, 0),
            pick(2, "b.com", &work, 1),
            pick(20, "a.com", &home, 0),
        ];
        let w = Environment::learn(&evs, &work, at(0), traits);
        let h = Environment::learn(&evs, &home, at(0), traits);
        assert!(w.bonus(&of(1)) > w.bonus(&of(20)));
        assert_eq!(w.bonus(&of(20)), 0);
        assert!(h.bonus(&of(20)) > h.bonus(&of(1)));
        // The same profile id in another browser is another profile.
        let mut safari = work.clone();
        safari.browser = BrowserKind::Safari;
        let s = Environment::learn(&evs, &safari, at(0), traits);
        assert_eq!(s.bonus(&of(1)), 0);
    }

    #[test]
    fn no_profile_id_no_environment() {
        let mut c = client("p");
        c.profile_id = None;
        let evs = [pick(1, "a.com", &c, 0)];
        let env = Environment::learn(&evs, &c, at(0), traits);
        assert_eq!(env.bonus(&of(1)), 0);
    }

    #[test]
    fn old_choices_fade_and_expired_ones_are_gone() {
        let c = client("p");
        // Ten old choices of the personal account, two recent ones of the
        // work account: 10 / 8 against 2.
        let mut evs: Vec<_> = (0..10).map(|_| pick(20, "a.com", &c, 90)).collect();
        evs.push(pick(1, "a.com", &c, 0));
        evs.push(pick(1, "b.com", &c, 0));
        let env = Environment::learn(&evs, &c, at(0), traits);
        assert!(env.bonus(&of(1)) > env.bonus(&of(20)));
        let evs = [pick(1, "a.com", &c, RETENTION_DAYS + 1)];
        let env = Environment::learn(&evs, &c, at(0), traits);
        assert_eq!(env.bonus(&of(1)), 0);
    }

    #[test]
    fn only_choices_of_known_items_count() {
        let c = client("p");
        let mut shown = pick(1, "a.com", &c, 0);
        shown.action = AutofillAction::Shown;
        let mut filled = pick(1, "a.com", &c, 0);
        filled.action = AutofillAction::Filled;
        let mut none = pick(1, "a.com", &c, 0);
        none.item_id = None;
        // Item 200: deleted since.
        let gone = pick(200, "a.com", &c, 0);
        let evs = [shown, filled, none, gone];
        let env = Environment::learn(&evs, &c, at(0), traits);
        assert_eq!(env.bonus(&of(1)), 0);
        // It takes no share from the others either.
        let evs = [pick(200, "a.com", &c, 0), pick(1, "a.com", &c, 0)];
        let env = Environment::learn(&evs, &c, at(0), traits);
        assert_eq!(env.bonus(&of(1)), 30);
    }

    #[test]
    fn the_order_of_the_events_does_not_matter() {
        let c = client("p");
        let mut evs: Vec<_> = (0..40)
            .map(|i| {
                pick(
                    if i % 3 == 0 { 20 } else { 1 },
                    "a.com",
                    &c,
                    i64::from(i) * 3,
                )
            })
            .collect();
        let a = Environment::learn(&evs, &c, at(0), traits);
        evs.reverse();
        let b = Environment::learn(&evs, &c, at(0), traits);
        for item in [1, 10, 20] {
            assert_eq!(a.bonus(&of(item)), b.bonus(&of(item)));
        }
    }
}
