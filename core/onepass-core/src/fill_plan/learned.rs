//! Learned account preference: a score bonus per item from the autofill
//! history of a site (`crate::autofill_history`), added to the candidate
//! score of `fill_plan::score`.
//!
//! Version 1 is a deterministic scorer, not a trained model: the last
//! choice in the same browser profile, decayed frecency of the user's
//! choices in that profile and on the site as a whole, with a penalty for
//! an item offered first and passed over. Its inputs are exactly the features a trained ranker would
//! use (per site and per context choice counts, rank shown, the lists
//! shown, the age of each event), so a model trained later on the device
//! from the same history (pairwise logistic or LambdaMART over the `Shown`
//! lists and the choices that followed) replaces `affinity` behind the same
//! signature, with this scorer as its baseline and fallback.
//!
//! Scale: `CONTEXT_LAST` equals `LAST_ON_SITE`, so the account chosen last
//! in a browser profile comes first there even when another profile used
//! another account on the site last (the synced usage memory), and a new
//! habit wins at its first choice over an old one; a typed username
//! (`TYPED_USERNAME`) still wins over everything.

use std::collections::BTreeMap;

use time::OffsetDateTime;

use crate::autofill_history::{AutofillAction, AutofillEvent, ClientContext, expired};
use crate::fill_plan::weights::JUST_PICKED_SECS;
use crate::id::Id;

/// Bonus of the item chosen last in the same browser and profile.
pub const CONTEXT_LAST: f64 = 80.0;
/// Most bonus from the choices made in the same browser and profile.
pub const CONTEXT_MAX: f64 = 80.0;
/// Most bonus from the choices made on the site in any context.
pub const SITE_MAX: f64 = 40.0;
/// Most penalty for an item offered first and passed over (or dismissed).
pub const PENALTY_MAX: f64 = 40.0;
/// Weight of a choice halves every this many days.
pub const HALF_LIFE_DAYS: f64 = 30.0;
/// A dismissal weighs this much of a passed-over first offer.
const DISMISS_WEIGHT: f64 = 0.5;
/// A first candidate with at least this bonus counts as remembered for the
/// confidence of a plan.
pub const TRUST: i64 = 80;

/// Weight of a choice made at `at`, seen at `now`.
pub(super) fn decay(now: OffsetDateTime, at: OffsetDateTime) -> f64 {
    let days = ((now - at).as_seconds_f64() / 86_400.0).max(0.0);
    (0.5f64).powf(days / HALF_LIFE_DAYS)
}

/// Decayed choices per key: an item here, an account, a domain or a vault
/// in `fill_plan::environment`.
pub(super) struct Tally<K> {
    by_key: BTreeMap<K, f64>,
    total: f64,
}

impl<K> Default for Tally<K> {
    fn default() -> Self {
        Tally {
            by_key: BTreeMap::new(),
            total: 0.0,
        }
    }
}

impl<K: Ord> Tally<K> {
    pub(super) fn add(&mut self, key: K, w: f64) {
        *self.by_key.entry(key).or_default() += w;
        self.total += w;
    }

    /// The key's share of the choices, times the confidence in that
    /// share (`n / (n + 1)` over the decayed count `n`).
    pub(super) fn part(&self, key: &K) -> f64 {
        if self.total <= 0.0 {
            return 0.0;
        }
        let share = self.by_key.get(key).copied().unwrap_or(0.0) / self.total;
        share * self.total / (self.total + 1.0)
    }
}

/// The bonus of each item that has one, from the events of one site, for
/// a plan made in `client` at `now`. Expired events are ignored. Pure and
/// deterministic: the same events give the same bonuses.
pub fn affinity(
    events: &[AutofillEvent],
    client: &ClientContext,
    now: OffsetDateTime,
) -> BTreeMap<Id, i64> {
    let mut ctx = Tally::default();
    let mut site = Tally::default();
    let mut passed: BTreeMap<Id, f64> = BTreeMap::new();
    // The latest choice in the context; a tie goes to the lowest item id,
    // as the tie of `last_on_site` does (`model::usage::last_used_on`).
    let mut last: Option<(OffsetDateTime, Id)> = None;
    for e in events.iter().filter(|e| !expired(e, now)) {
        let Some(item) = e.item_id else { continue };
        let w = decay(now, e.at);
        let same = e.client.same_context(client);
        if e.is_choice() {
            site.add(item, w);
            if same {
                ctx.add(item, w);
                if last.is_none_or(|(at, i)| e.at > at || (e.at == at && item < i)) {
                    last = Some((e.at, item));
                }
            }
        } else if same {
            match e.action {
                AutofillAction::PickedOther => *passed.entry(item).or_default() += w,
                AutofillAction::Dismissed => {
                    *passed.entry(item).or_default() += w * DISMISS_WEIGHT;
                }
                _ => {}
            }
        }
    }
    let mut items: Vec<Id> = site.by_key.keys().chain(passed.keys()).copied().collect();
    items.sort();
    items.dedup();
    let mut out = BTreeMap::new();
    for item in items {
        let chosen = ctx.by_key.get(&item).copied().unwrap_or(0.0);
        let neg = passed.get(&item).copied().unwrap_or(0.0);
        let penalty = PENALTY_MAX * neg / (neg + chosen + 1.0);
        let latest = if last.is_some_and(|(_, i)| i == item) {
            CONTEXT_LAST
        } else {
            0.0
        };
        let bonus = latest + CONTEXT_MAX * ctx.part(&item) + SITE_MAX * site.part(&item) - penalty;
        let b = bonus.round() as i64;
        if b != 0 {
            out.insert(item, b);
        }
    }
    out
}

/// The item chosen last on `site` in the same browser and profile, when that
/// choice is less than `JUST_PICKED_SECS` old: what the usage memory cannot
/// say, as it knows no profile and the Mac fill helper writes none
/// (`score::settle_pick`). A tie goes to the lowest item id, as in
/// `affinity`.
pub fn just_picked(
    events: &[AutofillEvent],
    site: &str,
    client: &ClientContext,
    now: OffsetDateTime,
) -> Option<Id> {
    let (at, item) = events
        .iter()
        .filter(|e| e.is_choice() && e.site == site && e.client.same_context(client))
        .filter_map(|e| e.item_id.map(|i| (e.at, i)))
        .max_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)))?;
    (0..JUST_PICKED_SECS)
        .contains(&(now - at).whole_seconds())
        .then_some(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autofill_history::{BrowserKind, EventSource};

    const NOW: i64 = 1_800_000_000;

    fn at(days_ago: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW - days_ago * 86_400).unwrap()
    }

    fn client(b: BrowserKind, profile: &str) -> ClientContext {
        ClientContext {
            browser: b,
            profile_id: Some(profile.into()),
            profile_name: None,
        }
    }

    fn ev(item: u8, action: AutofillAction, c: &ClientContext, days_ago: i64) -> AutofillEvent {
        AutofillEvent {
            at: at(days_ago),
            action,
            source: EventSource::Extension,
            site: "example.com".into(),
            item_id: Some(Id([item; 16])),
            rank: None,
            shown: vec![],
            client: c.clone(),
            device_id: None,
        }
    }

    #[test]
    fn no_history_no_bonus() {
        let c = client(BrowserKind::Chrome, "a");
        assert!(affinity(&[], &c, at(0)).is_empty());
    }

    #[test]
    fn choices_in_the_profile_lead_there_only() {
        let work = client(BrowserKind::Chrome, "work");
        let home = client(BrowserKind::Chrome, "home");
        let evs = vec![
            ev(1, AutofillAction::Picked, &work, 3),
            ev(1, AutofillAction::Picked, &work, 2),
            ev(2, AutofillAction::Picked, &home, 1),
            ev(2, AutofillAction::Picked, &home, 0),
        ];
        let w = affinity(&evs, &work, at(0));
        let h = affinity(&evs, &home, at(0));
        assert!(w[&Id([1; 16])] > w[&Id([2; 16])]);
        assert!(h[&Id([2; 16])] > h[&Id([1; 16])]);
        // Two choices in the profile beat `LAST_ON_SITE` (80).
        assert!(w[&Id([1; 16])] > crate::fill_plan::weights::LAST_ON_SITE);
    }

    #[test]
    fn exact_values_are_deterministic() {
        let c = client(BrowserKind::Safari, "s");
        let evs = vec![ev(1, AutofillAction::Picked, &c, 0)];
        // One fresh choice: last (80), ctx part 1/2 (40), site part 1/2 (20).
        assert_eq!(affinity(&evs, &c, at(0))[&Id([1; 16])], 140);
        // A month later the weight is halved: n = 0.5, part = 1/3.
        let later = OffsetDateTime::from_unix_timestamp(NOW + 30 * 86_400).unwrap();
        assert_eq!(affinity(&evs, &c, later)[&Id([1; 16])], 120);
    }

    #[test]
    fn a_new_habit_wins_at_its_first_choice() {
        let c = client(BrowserKind::Chrome, "a");
        let mut evs: Vec<AutofillEvent> = (0..5)
            .map(|d| ev(1, AutofillAction::Picked, &c, 30 + d))
            .collect();
        evs.push(ev(2, AutofillAction::Picked, &c, 0));
        let a = affinity(&evs, &c, at(0));
        assert!(a[&Id([2; 16])] > a[&Id([1; 16])], "{a:?}");
    }

    #[test]
    fn other_browser_counts_for_the_site_only() {
        let chrome = client(BrowserKind::Chrome, "a");
        let safari = client(BrowserKind::Safari, "a");
        let evs = vec![ev(1, AutofillAction::Picked, &chrome, 0)];
        assert_eq!(affinity(&evs, &safari, at(0))[&Id([1; 16])], 20);
    }

    #[test]
    fn passed_over_first_offer_is_penalized() {
        let c = client(BrowserKind::Chrome, "a");
        let evs = vec![
            ev(1, AutofillAction::PickedOther, &c, 0),
            ev(1, AutofillAction::PickedOther, &c, 0),
            ev(2, AutofillAction::Picked, &c, 0),
            ev(2, AutofillAction::Picked, &c, 0),
        ];
        let a = affinity(&evs, &c, at(0));
        assert!(a[&Id([1; 16])] < 0);
        assert!(a[&Id([2; 16])] > 0);
    }

    #[test]
    fn expired_events_are_ignored() {
        let c = client(BrowserKind::Chrome, "a");
        let evs = vec![ev(1, AutofillAction::Picked, &c, 200)];
        assert!(affinity(&evs, &c, at(0)).is_empty());
    }

    #[test]
    fn just_picked_is_the_last_choice_of_this_profile_on_this_site() {
        let c = client(BrowserKind::Chrome, "a");
        let mins = |m: i64| OffsetDateTime::from_unix_timestamp(NOW - m * 60).unwrap();
        let pick = |item: u8, c: &ClientContext, m: i64| {
            let mut e = ev(item, AutofillAction::Picked, c, 0);
            e.at = mins(m);
            e
        };
        let site = "example.com";
        let evs = vec![pick(1, &c, 10), pick(2, &c, 5)];
        assert_eq!(just_picked(&evs, site, &c, mins(0)), Some(Id([2; 16])));
        // Another site, another profile, an old choice, a list shown: none.
        assert_eq!(just_picked(&evs, "other.org", &c, mins(0)), None);
        let home = client(BrowserKind::Chrome, "b");
        assert_eq!(just_picked(&evs, site, &home, mins(0)), None);
        assert_eq!(just_picked(&evs, site, &c, mins(-60)), None);
        let mut shown = pick(3, &c, 1);
        shown.action = AutofillAction::Shown;
        assert_eq!(just_picked(&[shown], site, &c, mins(0)), None);
        // A choice dated after now (the clock moved back) is no recent one.
        assert_eq!(just_picked(&evs, site, &c, mins(30)), None);
        // The order of the events does not matter, a tie goes to the lowest id.
        let evs = vec![pick(2, &c, 5), pick(1, &c, 5), pick(3, &c, 9)];
        assert_eq!(just_picked(&evs, site, &c, mins(0)), Some(Id([1; 16])));
    }

    #[test]
    fn shown_alone_is_no_choice() {
        let c = client(BrowserKind::Chrome, "a");
        let mut e = ev(1, AutofillAction::Shown, &c, 0);
        e.shown = vec![Id([1; 16])];
        assert!(affinity(&[e], &c, at(0)).is_empty());
    }
}
