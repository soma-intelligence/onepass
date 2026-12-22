//! Candidate score, order and confidence (spec R4).
//!
//! Without usage memory and without a typed username the score is the match
//! quality alone: favorite, recency and frequency then only break ties in
//! `order`, which keeps the historic order of the two existing rankers.
//! The learned bonus of the autofill history (`fill_plan::learned`) is
//! added as it is: zero without history, so the order above is unchanged.
//!
//! What only guesses at the account (the address the page shows, the vault
//! preferred for the profile, the domain the page announces, the environment) is `Candidate::hint`: it
//! moves a candidate in `order` and is no part of the score. `ceiling` keeps
//! such a guess from ever raising the confidence.

use super::weights::{
    ASSOCIATED, DOMAIN, EXACT, FAVORITE, FREQUENCY_MAX, JUST_PICKED, JUST_PICKED_SECS,
    LAST_ON_SITE, MARGIN, RECENCY_MAX, SAME_SHAPE, TYPED_USERNAME,
};
use serde::Serialize;

use crate::id::Id;

const DAY: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchQuality {
    Exact,
    Domain,
    /// A domain known to share its credentials with the page's, never used
    /// there yet (`origin::item_match` makes it `Domain` once the item
    /// remembers the site). Offered in the menu, never chosen: a first
    /// candidate of this tier is `Low` confidence.
    Associated,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateKind {
    Login,
    Card,
    Identity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageSignal {
    pub last_on_site: bool,
    pub same_shape: bool,
    pub count: u32,
    /// Unix seconds.
    pub last_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub item_id: Id,
    pub kind: CandidateKind,
    pub quality: MatchQuality,
    pub favorite: bool,
    pub updated_at: i64,
    pub title: String,
    pub username_hash: Option<[u8; 32]>,
    pub usage: Option<UsageSignal>,
    /// A Login holding a one-time code secret (only these fill an Otp form).
    pub has_totp: bool,
    /// Learned bonus of the autofill history (`fill_plan::learned::affinity`)
    /// for the browser profile the plan is made in; 0 without history.
    pub affinity: i64,
    /// Order only: the sum of `weights::SHOWN_USERNAME`, `PREFERRED_VAULT`,
    /// `DOMAIN_HINT`, the environment bonus and a pick the usage memory does not hold.
    /// Never in `score`, so it never raises a confidence; 0 when nothing
    /// hints at this candidate.
    pub hint: i64,
    /// The item lives in a vault nobody else can write to (a personal
    /// vault). False for a shared vault, and whenever the caller does not
    /// know: only an item of the user's own gets the `sole_exact` trust,
    /// never one a member of a shared vault could have planted.
    pub private_vault: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tiebreak {
    /// Lowercase title (the bridge order).
    Title,
    /// Favorite first, then most recently updated (the FFI order).
    FavoriteThenRecent,
}

/// Ordered: `Low < Medium < High`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

fn recency(now: i64, last_at: i64) -> i64 {
    let age = now - last_at;
    let r = if age < DAY {
        5
    } else if age < 30 * DAY {
        3
    } else if age < 365 * DAY {
        1
    } else {
        0
    };
    r.min(RECENCY_MAX)
}

fn typed_match(c: &Candidate, typed: Option<&[u8; 32]>) -> bool {
    matches!((typed, c.username_hash.as_ref()), (Some(t), Some(h)) if t == h)
}

pub fn score(c: &Candidate, typed: Option<&[u8; 32]>, now: i64) -> i64 {
    let mut s = match c.quality {
        MatchQuality::Exact => EXACT,
        MatchQuality::Domain => DOMAIN,
        MatchQuality::Associated => ASSOCIATED,
        MatchQuality::Other => 0,
    };
    let typed_hit = typed_match(c, typed);
    if typed_hit {
        s += TYPED_USERNAME;
    }
    if c.usage.is_some() || typed_hit {
        if c.favorite {
            s += FAVORITE;
        }
        if let Some(u) = &c.usage {
            if u.last_on_site {
                s += LAST_ON_SITE;
            }
            if u.same_shape {
                s += SAME_SHAPE;
            }
            s += recency(now, u.last_at);
            s += i64::from(u.count).min(FREQUENCY_MAX);
        }
    }
    s + c.affinity
}

/// `JUST_PICKED` for the account chosen last on the site within
/// `JUST_PICKED_SECS`. Ordering only: it never raises the confidence (a
/// plan `High` can fill and submit on its own).
pub fn just_picked(c: &Candidate, now: i64) -> i64 {
    match &c.usage {
        Some(u) if u.last_on_site && (0..JUST_PICKED_SECS).contains(&(now - u.last_at)) => {
            JUST_PICKED
        }
        _ => 0,
    }
}

/// Gives `JUST_PICKED` to the account picked in this very browser profile.
///
/// The usage memory of an item knows no profile: an account picked in one
/// profile would lead in every other one for an hour, over the vault set
/// there by hand. So when the history keeps the choices of this device
/// (`history`), it alone says which account was just picked here (`picked`,
/// from `learned::just_picked`), and the usage memory only says that the
/// account was used: the score does not change, as an hour ago is still
/// today for `recency`. Without a history, the usage memory stays the only
/// witness.
pub fn settle_pick(c: &mut Candidate, picked: Option<Id>, history: bool, now: i64) {
    if history && let Some(u) = &mut c.usage {
        u.last_at = u.last_at.min(now - JUST_PICKED_SECS);
    }
    // Once: the usage memory may already say it.
    if picked == Some(c.item_id) && just_picked(c, now) == 0 {
        c.hint += JUST_PICKED;
    }
}

/// Score (plus `just_picked` and the hint) descending, then quality, then
/// the tiebreak. Stable.
pub fn order(cands: &mut [Candidate], typed: Option<&[u8; 32]>, now: i64, tiebreak: Tiebreak) {
    let key = |c: &Candidate| score(c, typed, now) + just_picked(c, now) + c.hint;
    cands.sort_by(|a, b| {
        let by_score = key(b).cmp(&key(a));
        by_score
            .then(a.quality.cmp(&b.quality))
            .then_with(|| match tiebreak {
                Tiebreak::Title => a.title.to_lowercase().cmp(&b.title.to_lowercase()),
                Tiebreak::FavoriteThenRecent => b
                    .favorite
                    .cmp(&a.favorite)
                    .then(b.updated_at.cmp(&a.updated_at)),
            })
    });
}

/// The best candidate is the only one matching the page's exact host, every
/// other one matches its registrable domain (or an associated one) only,
/// and nothing remembers this site: no other candidate was used here or
/// learned, and the first one was not passed over. `confidence` trusts it
/// like a single candidate.
///
/// Only for an item of the user's own (`Candidate::private_vault`): in a
/// shared vault another member can save a login on the exact host of a
/// site, and the user would be signed in to that member's account without
/// a click.
pub fn sole_exact(ranked: &[Candidate]) -> bool {
    let Some((first, rest)) = ranked.split_first() else {
        return false;
    };
    first.quality == MatchQuality::Exact
        && first.private_vault
        && first.affinity >= 0
        && !rest.is_empty()
        && rest.iter().all(|c| {
            matches!(c.quality, MatchQuality::Domain | MatchQuality::Associated)
                && c.usage.is_none()
                && c.affinity <= 0
        })
}

/// `ranked` is ordered and `scores[i]` is the score of `ranked[i]`. A typed
/// username shows as a first score of at least `TYPED_USERNAME`.
///
/// An `Associated` candidate is a menu entry only: first, it makes the
/// plan `Low` (even with a typed username); behind, it is not a rival and
/// never lowers the confidence in the direct matches.
///
/// The rival is the best score behind the first one, wherever it stands: a
/// first candidate that leads by an order-only bonus trails it.
pub fn confidence(ranked: &[Candidate], scores: &[i64], role_min_ok: bool) -> Confidence {
    let Some(first) = ranked.first() else {
        return Confidence::Low;
    };
    if first.quality == MatchQuality::Associated {
        return Confidence::Low;
    }
    let top = scores.first().copied().unwrap_or(0);
    let remembered = first.usage.is_some_and(|u| u.last_on_site)
        || first.affinity >= super::learned::TRUST
        || top >= TYPED_USERNAME;
    let rival = ranked
        .iter()
        .zip(scores)
        .skip(1)
        .filter(|(c, _)| c.quality != MatchQuality::Associated)
        .map(|(_, s)| *s)
        .max();
    let Some(second) = rival else {
        return if role_min_ok {
            Confidence::High
        } else {
            Confidence::Medium
        };
    };
    if top == second && !remembered {
        return Confidence::Low;
    }
    if top - second >= MARGIN && remembered && role_min_ok {
        return Confidence::High;
    }
    if role_min_ok && sole_exact(ranked) {
        return Confidence::High;
    }
    Confidence::Medium
}

/// The most confidence a hinted ranking may get: that of the same
/// candidates ranked without their hints, for `role_min_ok` false then
/// true. `High` for both when no candidate has a hint: the ranking stands
/// as it is.
pub fn ceiling(
    ranked: &[Candidate],
    typed: Option<&[u8; 32]>,
    now: i64,
    tiebreak: Tiebreak,
) -> [Confidence; 2] {
    if ranked.iter().all(|c| c.hint == 0) {
        return [Confidence::High; 2];
    }
    let mut plain = ranked.to_vec();
    for c in &mut plain {
        c.hint = 0;
    }
    order(&mut plain, typed, now, tiebreak);
    let scores: Vec<i64> = plain.iter().map(|c| score(c, typed, now)).collect();
    [false, true].map(|ok| confidence(&plain, &scores, ok))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fill_plan::weights::{DOMAIN_HINT, ENVIRONMENT_MAX, PREFERRED_VAULT};
    use proptest::prelude::*;

    const NOW: i64 = 1_800_000_000;

    fn cand(n: u8, quality: MatchQuality) -> Candidate {
        Candidate {
            item_id: Id([n; 16]),
            kind: CandidateKind::Login,
            quality,
            favorite: false,
            updated_at: 0,
            title: format!("t{n}"),
            username_hash: None,
            usage: None,
            has_totp: false,
            affinity: 0,
            hint: 0,
            private_vault: true,
        }
    }

    fn usage(
        last_on_site: bool,
        same_shape: bool,
        count: u32,
        last_at: i64,
    ) -> Option<UsageSignal> {
        Some(UsageSignal {
            last_on_site,
            same_shape,
            count,
            last_at,
        })
    }

    fn sc(c: &Candidate) -> i64 {
        score(c, None, NOW)
    }

    #[test]
    fn exact_beats_domain() {
        assert!(sc(&cand(1, MatchQuality::Exact)) > sc(&cand(2, MatchQuality::Domain)));
    }

    #[test]
    fn last_on_site_beats_exact_without_memory() {
        let mut d = cand(1, MatchQuality::Domain);
        d.usage = usage(true, false, 0, 0);
        assert_eq!(sc(&d), 140);
        assert!(sc(&d) > sc(&cand(2, MatchQuality::Exact)));
    }

    #[test]
    fn account_just_picked_wins_the_next_step() {
        // B: saved for the exact host, favorite, same form, picked often
        // (learned habit near its top, `learned::affinity`).
        let mut b = cand(2, MatchQuality::Exact);
        b.favorite = true;
        b.usage = usage(false, true, 99, NOW - 2 * DAY);
        b.affinity = 120;
        // A: saved for the domain, picked on the username page a minute ago
        // (`CONTEXT_LAST` in its learned bonus). Without the boost B led.
        let mut a = cand(1, MatchQuality::Domain);
        a.usage = usage(true, false, 1, NOW - 60);
        a.affinity = 80;
        let first = |a: &Candidate, b: &Candidate, typed: Option<&[u8; 32]>| {
            let mut v = vec![b.clone(), a.clone()];
            order(&mut v, typed, NOW, Tiebreak::FavoriteThenRecent);
            v[0].item_id
        };
        assert_eq!(first(&a, &b, None), Id([1; 16]));
        // Order only: the score, and so the confidence, still sees B ahead.
        assert!(sc(&a) < sc(&b));
        // Picked again within the hourly throttle: `last_at` stayed older.
        a.usage = usage(true, false, 1, NOW - 50 * 60);
        assert_eq!(first(&a, &b, None), Id([1; 16]));
        // Two hours later the habit counts again.
        a.usage = usage(true, false, 1, NOW - 2 * 3600);
        assert_eq!(first(&a, &b, None), Id([2; 16]));
        // A typed username still names the account outright.
        let hash = [7u8; 32];
        b.username_hash = Some(hash);
        a.usage = usage(true, false, 1, NOW - 60);
        assert_eq!(first(&a, &b, Some(&hash)), Id([2; 16]));
    }

    #[test]
    fn a_pick_of_another_profile_is_a_use_and_no_pick() {
        // Used a minute ago, in whatever profile.
        let mut c = cand(1, MatchQuality::Domain);
        c.usage = usage(true, true, 3, NOW - 60);
        let before = sc(&c);
        // No history: the usage memory is the only witness.
        let mut alone = c.clone();
        settle_pick(&mut alone, None, false, NOW);
        assert_eq!(alone, c);
        // The history names no pick here, or another account.
        for picked in [None, Some(Id([2; 16]))] {
            let mut d = c.clone();
            settle_pick(&mut d, picked, true, NOW);
            assert_eq!((just_picked(&d, NOW), d.hint), (0, 0));
            assert_eq!(sc(&d), before);
        }
        // Picked here: the same lead with and without a history, once.
        for history in [false, true] {
            let mut d = c.clone();
            settle_pick(&mut d, Some(Id([1; 16])), history, NOW);
            assert_eq!(just_picked(&d, NOW) + d.hint, JUST_PICKED);
            assert_eq!(sc(&d), before);
        }
        // An older use keeps its date.
        let mut old = cand(1, MatchQuality::Domain);
        old.usage = usage(true, false, 1, NOW - 40 * DAY);
        let kept = old.clone();
        settle_pick(&mut old, None, true, NOW);
        assert_eq!(old, kept);
    }

    fn first_of(v: &[Candidate], typed: Option<&[u8; 32]>) -> Id {
        let mut v = v.to_vec();
        order(&mut v, typed, NOW, Tiebreak::FavoriteThenRecent);
        v[0].item_id
    }

    #[test]
    fn a_hint_moves_the_order_and_never_the_score() {
        // B: the better match, a habit of the site.
        let mut b = cand(2, MatchQuality::Exact);
        b.usage = usage(true, true, 9, NOW - 2 * DAY);
        let mut a = cand(1, MatchQuality::Domain);
        assert_eq!(first_of(&[b.clone(), a.clone()], None), Id([2; 16]));
        let before = sc(&a);
        a.hint = PREFERRED_VAULT;
        assert_eq!(sc(&a), before);
        assert_eq!(first_of(&[b.clone(), a.clone()], None), Id([1; 16]));
        // The environment chooses among equals, never over a habit here.
        a.hint = ENVIRONMENT_MAX;
        assert_eq!(first_of(&[b.clone(), a.clone()], None), Id([2; 16]));
        let mut c = cand(3, MatchQuality::Domain);
        c.favorite = true;
        assert_eq!(first_of(&[c.clone(), a.clone()], None), Id([1; 16]));
    }

    #[test]
    fn signals_rank_as_the_spec_says() {
        // Typed, just picked, vault, announced domain, habit: strongest first.
        let hash = [7u8; 32];
        let mut typed = cand(1, MatchQuality::Domain);
        typed.username_hash = Some(hash);
        let mut picked = cand(2, MatchQuality::Domain);
        picked.usage = usage(true, false, 1, NOW - 60);
        let mut vault = cand(3, MatchQuality::Domain);
        vault.hint = PREFERRED_VAULT + ENVIRONMENT_MAX;
        let mut announced = cand(4, MatchQuality::Domain);
        announced.hint = DOMAIN_HINT;
        let mut habit = cand(5, MatchQuality::Domain);
        habit.affinity = 200;
        let mut v = vec![habit, announced, vault, picked, typed];
        order(&mut v, Some(&hash), NOW, Tiebreak::FavoriteThenRecent);
        let ids: Vec<u8> = v.iter().map(|c| c.item_id.0[0]).collect();
        assert_eq!(ids, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_hinted_first_candidate_is_never_trusted_over_a_better_one() {
        // The sole exact host was `High`; the hint puts a domain match first.
        let mut a = cand(1, MatchQuality::Domain);
        a.hint = PREFERRED_VAULT;
        a.affinity = 0;
        let mut v = vec![cand(2, MatchQuality::Exact), a];
        order(&mut v, None, NOW, Tiebreak::FavoriteThenRecent);
        assert_eq!(v[0].item_id, Id([1; 16]));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
        // Trusted through the history (`TRUST`), next to a weak third: the
        // rival is the best score behind it, not the next in the list.
        let mut a = cand(1, MatchQuality::Domain);
        a.affinity = 80;
        a.hint = PREFERRED_VAULT;
        let mut weak = cand(3, MatchQuality::Domain);
        weak.hint = DOMAIN_HINT;
        let mut b = cand(2, MatchQuality::Exact);
        b.usage = usage(true, false, 1, NOW - 2 * DAY);
        let mut v = vec![b, weak, a];
        order(&mut v, None, NOW, Tiebreak::FavoriteThenRecent);
        let ids: Vec<u8> = v.iter().map(|c| c.item_id.0[0]).collect();
        assert_eq!(ids, [1, 3, 2]);
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
    }

    #[test]
    fn the_ceiling_is_the_confidence_without_the_hints() {
        let v = vec![cand(1, MatchQuality::Exact), cand(2, MatchQuality::Exact)];
        let at = |v: &[Candidate]| ceiling(v, None, NOW, Tiebreak::FavoriteThenRecent);
        assert_eq!(at(&v), [Confidence::High; 2]);
        // Two tied logins are a menu; a hint on a third one behind them would
        // read as a plan (`Medium`) without the ceiling.
        let mut c = cand(3, MatchQuality::Domain);
        c.hint = PREFERRED_VAULT;
        let mut v = vec![v[0].clone(), v[1].clone(), c];
        order(&mut v, None, NOW, Tiebreak::FavoriteThenRecent);
        assert_eq!(v[0].item_id, Id([3; 16]));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
        assert_eq!(at(&v), [Confidence::Low; 2]);
    }

    #[test]
    fn same_shape_adds_twenty() {
        let mut a = cand(1, MatchQuality::Exact);
        a.usage = usage(false, false, 0, 0);
        let mut b = a.clone();
        b.usage = usage(false, true, 0, 0);
        assert_eq!(sc(&b) - sc(&a), 20);
    }

    #[test]
    fn typed_username_is_decisive() {
        let hash = [7u8; 32];
        let mut d = cand(1, MatchQuality::Domain);
        d.username_hash = Some(hash);
        let mut e = cand(2, MatchQuality::Exact);
        e.usage = usage(true, true, 99, NOW);
        e.favorite = true;
        assert!(score(&d, Some(&hash), NOW) > score(&e, Some(&hash), NOW));
    }

    #[test]
    fn favorite_only_breaks_ties() {
        let a = cand(1, MatchQuality::Exact);
        let mut b = cand(2, MatchQuality::Exact);
        b.favorite = true;
        assert_eq!(sc(&a), sc(&b));
        let mut v = vec![a, b];
        order(&mut v, None, NOW, Tiebreak::FavoriteThenRecent);
        assert_eq!(v[0].item_id, Id([2; 16]));
    }

    #[test]
    fn recency_capped_at_five() {
        let mut a = cand(1, MatchQuality::Exact);
        a.usage = usage(false, false, 0, NOW);
        assert_eq!(sc(&a) - 100, 5);
        a.usage = usage(false, false, 0, NOW - 2 * DAY);
        assert_eq!(sc(&a) - 100, 3);
        a.usage = usage(false, false, 0, NOW - 100 * DAY);
        assert_eq!(sc(&a) - 100, 1);
        a.usage = usage(false, false, 0, NOW - 400 * DAY);
        assert_eq!(sc(&a) - 100, 0);
    }

    #[test]
    fn frequency_capped_at_five() {
        let mut a = cand(1, MatchQuality::Exact);
        a.usage = usage(false, false, 3, 0);
        assert_eq!(sc(&a), 103);
        a.usage = usage(false, false, 1000, 0);
        assert_eq!(sc(&a), 105);
    }

    fn scores(v: &[Candidate]) -> Vec<i64> {
        v.iter().map(sc).collect()
    }

    #[test]
    fn single_candidate_is_high() {
        let v = vec![cand(1, MatchQuality::Exact)];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::High);
    }

    #[test]
    fn tie_without_memory_is_low() {
        let v = vec![cand(1, MatchQuality::Exact), cand(2, MatchQuality::Exact)];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Low);
    }

    #[test]
    fn margin_with_memory_is_high() {
        let mut a = cand(1, MatchQuality::Exact);
        a.usage = usage(true, false, 0, 0);
        let v = vec![a, cand(2, MatchQuality::Exact)];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::High);
    }

    #[test]
    fn margin_without_memory_or_typed_is_medium() {
        let v = vec![cand(1, MatchQuality::Exact), cand(2, MatchQuality::Other)];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
    }

    #[test]
    fn below_margin_is_medium() {
        let mut a = cand(1, MatchQuality::Exact);
        a.usage = usage(true, false, 0, 0);
        let b = cand(2, MatchQuality::Exact);
        let v = vec![a, b];
        // 180 against 100 is a lead of 80; shrink it under the margin.
        let s = [130, 100];
        assert_eq!(confidence(&v, &s, true), Confidence::Medium);
    }

    #[test]
    fn weak_roles_cap_at_medium() {
        let v = vec![cand(1, MatchQuality::Exact)];
        assert_eq!(confidence(&v, &scores(&v), false), Confidence::Medium);
    }

    #[test]
    fn typed_match_gives_high() {
        let hash = [7u8; 32];
        let mut d = cand(1, MatchQuality::Domain);
        d.username_hash = Some(hash);
        let v = vec![d, cand(2, MatchQuality::Other)];
        let s: Vec<i64> = v.iter().map(|c| score(c, Some(&hash), NOW)).collect();
        assert_eq!(confidence(&v, &s, true), Confidence::High);
    }

    #[test]
    fn two_typed_matches_tied_is_medium() {
        let hash = [7u8; 32];
        let mut a = cand(1, MatchQuality::Domain);
        a.username_hash = Some(hash);
        let mut b = cand(2, MatchQuality::Domain);
        b.username_hash = Some(hash);
        let v = vec![a, b];
        let s: Vec<i64> = v.iter().map(|c| score(c, Some(&hash), NOW)).collect();
        assert_eq!(s[0], s[1]);
        assert_eq!(confidence(&v, &s, true), Confidence::Medium);
    }

    #[test]
    fn learned_affinity_lifts_and_trusts() {
        let mut a = cand(1, MatchQuality::Domain);
        a.affinity = 120;
        let mut b = cand(2, MatchQuality::Exact);
        b.usage = usage(true, false, 0, 0);
        // 60 + 120 against 100 + 80.
        assert_eq!(sc(&a), 180);
        assert_eq!(sc(&b), 180);
        a.affinity = 121;
        let mut v = vec![b, a];
        order(&mut v, None, NOW, Tiebreak::Title);
        assert_eq!(v[0].item_id, Id([1; 16]));
        let s = scores(&v);
        // Remembered through the history, with a lead under the margin.
        assert_eq!(confidence(&v, &s, true), Confidence::Medium);
        let v = vec![v[0].clone(), cand(3, MatchQuality::Other)];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::High);
    }

    #[test]
    fn sole_exact_among_domain_matches_is_high() {
        let v = vec![
            cand(1, MatchQuality::Exact),
            cand(2, MatchQuality::Domain),
            cand(3, MatchQuality::Domain),
        ];
        assert!(sole_exact(&v));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::High);
        // Weak roles still cap it.
        assert_eq!(confidence(&v, &scores(&v), false), Confidence::Medium);
    }

    #[test]
    fn sole_exact_is_for_an_item_of_a_private_vault_only() {
        // A member of a shared vault saved the exact host: no such trust.
        // As before the rule, the better match is never `High` (nothing is
        // submitted for the user).
        let planted = Candidate {
            private_vault: false,
            ..cand(1, MatchQuality::Exact)
        };
        let v = vec![planted.clone(), cand(2, MatchQuality::Domain)];
        assert!(!sole_exact(&v));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
        // The user's own exact host beside a shared domain match: trusted.
        let shared_domain = Candidate {
            private_vault: false,
            ..cand(2, MatchQuality::Domain)
        };
        let v = vec![cand(1, MatchQuality::Exact), shared_domain];
        assert!(sole_exact(&v));
        // Alone, the shared item is a single candidate as before.
        let v = vec![planted];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::High);
    }

    #[test]
    fn two_exact_without_memory_stay_a_menu() {
        let v = vec![
            cand(1, MatchQuality::Exact),
            cand(2, MatchQuality::Exact),
            cand(3, MatchQuality::Domain),
        ];
        assert!(!sole_exact(&v));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Low);
    }

    #[test]
    fn sole_exact_needs_no_memory_elsewhere() {
        // A domain match used here before (not last): the site has memory.
        let mut d = cand(2, MatchQuality::Domain);
        d.usage = usage(false, false, 1, 0);
        let v = vec![cand(1, MatchQuality::Exact), d];
        assert!(!sole_exact(&v));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
        // A domain match the history prefers.
        let mut d = cand(2, MatchQuality::Domain);
        d.affinity = 10;
        let v = vec![cand(1, MatchQuality::Exact), d];
        assert!(!sole_exact(&v));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
        // The exact one was offered first and passed over.
        let mut e = cand(1, MatchQuality::Exact);
        e.affinity = -5;
        let v = vec![e, cand(2, MatchQuality::Domain)];
        assert!(!sole_exact(&v));
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Medium);
        // An unmatched candidate (a manual choice) is no domain match.
        let v = vec![cand(1, MatchQuality::Exact), cand(2, MatchQuality::Other)];
        assert!(!sole_exact(&v));
        // One candidate is not "several".
        assert!(!sole_exact(&[cand(1, MatchQuality::Exact)]));
    }

    #[test]
    fn typed_username_still_wins_over_the_sole_exact() {
        let hash = [7u8; 32];
        let mut d = cand(2, MatchQuality::Domain);
        d.username_hash = Some(hash);
        let mut v = vec![cand(1, MatchQuality::Exact), d];
        order(&mut v, Some(&hash), NOW, Tiebreak::Title);
        assert_eq!(v[0].item_id, Id([2; 16]));
        let s: Vec<i64> = v.iter().map(|c| score(c, Some(&hash), NOW)).collect();
        assert!(!sole_exact(&v));
        assert_eq!(confidence(&v, &s, true), Confidence::High);
    }

    #[test]
    fn associated_ranks_below_domain_and_above_other() {
        let a = sc(&cand(1, MatchQuality::Associated));
        assert!(sc(&cand(2, MatchQuality::Domain)) > a);
        assert!(a > sc(&cand(3, MatchQuality::Other)));
        let mut v = vec![
            cand(1, MatchQuality::Other),
            cand(2, MatchQuality::Associated),
            cand(3, MatchQuality::Domain),
            cand(4, MatchQuality::Exact),
        ];
        order(&mut v, None, NOW, Tiebreak::Title);
        let ids: Vec<u8> = v.iter().map(|c| c.item_id.0[0]).collect();
        assert_eq!(ids, [4, 3, 2, 1]);
    }

    #[test]
    fn associated_first_is_always_low() {
        let v = vec![cand(1, MatchQuality::Associated)];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Low);
        // Even with the typed username of that account.
        let hash = [7u8; 32];
        let mut a = cand(1, MatchQuality::Associated);
        a.username_hash = Some(hash);
        let mut v = vec![cand(2, MatchQuality::Domain), a];
        order(&mut v, Some(&hash), NOW, Tiebreak::Title);
        assert_eq!(v[0].item_id, Id([1; 16]));
        let s: Vec<i64> = v.iter().map(|c| score(c, Some(&hash), NOW)).collect();
        assert_eq!(confidence(&v, &s, true), Confidence::Low);
    }

    #[test]
    fn associated_behind_is_no_rival() {
        // One direct match stays a single candidate.
        let v = vec![
            cand(1, MatchQuality::Domain),
            cand(2, MatchQuality::Associated),
        ];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::High);
        // Two tied direct matches stay a menu.
        let v = vec![
            cand(1, MatchQuality::Domain),
            cand(2, MatchQuality::Domain),
            cand(3, MatchQuality::Associated),
        ];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::Low);
        // One exact, the rest associated: the sole exact host.
        let v = vec![
            cand(1, MatchQuality::Exact),
            cand(2, MatchQuality::Associated),
        ];
        assert_eq!(confidence(&v, &scores(&v), true), Confidence::High);
    }

    #[test]
    fn no_candidate_is_low() {
        assert_eq!(confidence(&[], &[], true), Confidence::Low);
    }

    #[test]
    fn title_tiebreak_matches_bridge_sort() {
        let mut v = vec![
            cand(1, MatchQuality::Domain),
            cand(2, MatchQuality::Exact),
            cand(3, MatchQuality::Exact),
        ];
        v[0].title = "alpha".into();
        v[1].title = "Zed".into();
        v[2].title = "bob".into();
        order(&mut v, None, NOW, Tiebreak::Title);
        let titles: Vec<_> = v.iter().map(|c| c.title.as_str()).collect();
        assert_eq!(titles, ["bob", "Zed", "alpha"]);
    }

    fn quality_strategy() -> impl Strategy<Value = MatchQuality> {
        prop_oneof![
            Just(MatchQuality::Exact),
            Just(MatchQuality::Domain),
            Just(MatchQuality::Associated),
            Just(MatchQuality::Other)
        ]
    }

    fn list_strategy() -> impl Strategy<Value = Vec<Candidate>> {
        prop::collection::vec(
            (quality_strategy(), any::<bool>(), 0i64..5, "[a-zA-Z]{0,3}"),
            0..12,
        )
        .prop_map(|rows| {
            rows.into_iter()
                .enumerate()
                .map(|(i, (q, fav, upd, title))| {
                    let mut c = cand(i as u8, q);
                    c.favorite = fav;
                    c.updated_at = upd;
                    c.title = title;
                    c
                })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        // The bridge comparator, verbatim: quality then lowercase title.
        #[test]
        fn title_order_equals_bridge_oracle(v in list_strategy()) {
            let mut oracle = v.clone();
            oracle.sort_by(|a, b| {
                a.quality
                    .cmp(&b.quality)
                    .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            });
            let mut got = v;
            order(&mut got, None, NOW, Tiebreak::Title);
            prop_assert_eq!(got, oracle);
        }

        // Whatever the hints, a hinted ranking under its ceiling is never
        // trusted more than the same candidates without them, and `High`
        // names the same item.
        #[test]
        fn hints_never_raise_the_confidence(
            v in list_strategy(),
            extra in prop::collection::vec(
                (0i64..700, -40i64..200, any::<bool>(), any::<bool>(), 0i64..200_000),
                12,
            ),
        ) {
            let mut v = v;
            let mut last_given = false;
            for (c, (hint, affinity, used, last, age)) in v.iter_mut().zip(&extra) {
                c.hint = *hint;
                c.affinity = *affinity;
                let last = *last && !last_given;
                last_given |= last && *used;
                c.usage = used.then_some(UsageSignal {
                    last_on_site: last,
                    same_shape: false,
                    count: 1,
                    last_at: NOW - age,
                });
            }
            let mut plain = v.clone();
            for c in &mut plain {
                c.hint = 0;
            }
            let tb = Tiebreak::FavoriteThenRecent;
            order(&mut plain, None, NOW, tb);
            order(&mut v, None, NOW, tb);
            for ok in [true, false] {
                let base = confidence(&plain, &scores(&plain), ok);
                let got = confidence(&v, &scores(&v), ok)
                    .min(ceiling(&v, None, NOW, tb)[usize::from(ok)]);
                prop_assert!(got <= base);
                if got == Confidence::High {
                    prop_assert_eq!(v[0].item_id, plain[0].item_id);
                }
            }
        }

        // The FFI comparator, verbatim: quality, favorite first, newest first.
        #[test]
        fn favorite_recent_order_equals_ffi_oracle(v in list_strategy()) {
            let mut oracle = v.clone();
            oracle.sort_by(|a, b| {
                a.quality
                    .cmp(&b.quality)
                    .then(b.favorite.cmp(&a.favorite))
                    .then(b.updated_at.cmp(&a.updated_at))
            });
            let mut got = v;
            order(&mut got, None, NOW, Tiebreak::FavoriteThenRecent);
            prop_assert_eq!(got, oracle);
        }
    }
}
