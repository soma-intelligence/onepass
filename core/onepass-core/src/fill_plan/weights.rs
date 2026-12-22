//! Weights of the candidate score (spec R4).

pub const EXACT: i64 = 100;
pub const DOMAIN: i64 = 60;
/// An associated domain (`origin::UrlMatch::Associated`): below `DOMAIN`.
pub const ASSOCIATED: i64 = 30;
pub const LAST_ON_SITE: i64 = 80;
/// Order only (`score::order`, never the score that sets the confidence):
/// the account chosen last on the site in this browser profile
/// (`score::settle_pick`), within `JUST_PICKED_SECS`, comes first. A sign-in in two steps (username page, then password page) keeps
/// the account picked at the first step over any habit, favorite or better
/// match. Below `TYPED_USERNAME`, which names the account outright.
pub const JUST_PICKED: i64 = 500;
/// The hourly rewrite throttle (`model::usage::REWRITE_AFTER_SECS`): a use
/// of the same item within the hour keeps the older `last_at`, so a shorter
/// window would miss a pick made again.
pub const JUST_PICKED_SECS: i64 = crate::model::usage::REWRITE_AFTER_SECS;
/// Order only (`Candidate::hint`): the account the page itself names on a
/// password step (`PageContext::shown_username_hash`). It goes first like a
/// typed one, but the page chose it, so it never makes a plan sure.
pub const SHOWN_USERNAME: i64 = TYPED_USERNAME;
/// Order only (`Candidate::hint`): the vault the user set for this browser
/// profile by hand. Below `JUST_PICKED`, so an account picked at the first
/// step of a sign-in stays; above what `fill_plan::learned` gives (200), so
/// the user's setting wins over a habit.
pub const PREFERRED_VAULT: i64 = 250;
/// Order only (`Candidate::hint`): the e-mail domain the page announces
/// (`hd`, `PageContext::account_domain_hash`).
pub const DOMAIN_HINT: i64 = 220;
/// Order only (`Candidate::hint`): the most `fill_plan::environment` gives.
/// Enough to choose among logins that match alike, never enough to pass a
/// habit of the site.
pub const ENVIRONMENT_MAX: i64 = 60;
pub const SAME_SHAPE: i64 = 20;
pub const TYPED_USERNAME: i64 = 1000;
pub const FAVORITE: i64 = 5;
pub const RECENCY_MAX: i64 = 5;
pub const FREQUENCY_MAX: i64 = 5;
/// Lead the best candidate needs over the second one to be trusted.
pub const MARGIN: i64 = 40;
/// Minimum role confidence for a field to be filled without asking.
pub const ROLE_MIN: f32 = 0.6;
