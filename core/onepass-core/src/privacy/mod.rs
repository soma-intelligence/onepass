//! The privacy suite (spec `2026-12-04-privacy-suite-design.md`, card OP-19): the addresses of
//! the vault, the email breach report, the data broker catalog, the GDPR and CCPA letters with
//! their legal deadlines, the request tracker, the key that signs calls to the privacy service
//! and seals what it must read, and the over-sharing view. No network here: the apps call the
//! service and hand the answers to these functions.

pub mod breaches;
pub mod brokers;
pub mod deadlines;
pub mod emails;
pub mod key;
pub mod letters;
pub mod oversharing;
pub mod requests;

/// The registrable domain (eTLD+1) of a host, lowercase, or the host itself when the public
/// suffix list does not know it.
pub(crate) fn site_of(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    psl::domain_str(&host).map_or(host.clone(), str::to_owned)
}
