//! What this device has seen of each site over time (spec 3.6): the last
//! observation, and the day a site moved from classic to post-quantum key
//! exchange. Device-local: sealed by the repository, never synced.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::observe::{Kex, Observation};

/// A host is probed again after this many seconds (7 days).
pub const PROBE_EVERY_SECS: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRecord {
    pub last: Observation,
    /// Unix seconds of the first post-quantum observation after a classic
    /// one. `None` while the site never moved under our eyes.
    pub pq_since: Option<i64>,
    /// A classic key exchange was seen on this host at some point.
    pub seen_classic: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportHistory {
    pub hosts: BTreeMap<String, HostRecord>,
}

impl TransportHistory {
    /// Folds one observation in.
    ///
    /// An `Unknown` key exchange never replaces a known one: a timeout says
    /// nothing about the site. A post-quantum observation after a classic
    /// one starts `pq_since`; a classic one after that clears it (the site
    /// went back).
    pub fn record(&mut self, obs: Observation) {
        let key = obs.host.clone();
        match self.hosts.get_mut(&key) {
            None => {
                let seen_classic = matches!(obs.kex, Kex::Classic { .. });
                self.hosts.insert(
                    key,
                    HostRecord {
                        last: obs,
                        pq_since: None,
                        seen_classic,
                    },
                );
            }
            Some(rec) => {
                if !obs.kex.is_known() && rec.last.kex.is_known() {
                    rec.last.observed_at = rec.last.observed_at.max(obs.observed_at);
                    return;
                }
                match obs.kex {
                    Kex::Classic { .. } => {
                        rec.seen_classic = true;
                        rec.pq_since = None;
                    }
                    Kex::Pq { .. } if rec.seen_classic && rec.pq_since.is_none() => {
                        rec.pq_since = Some(obs.observed_at);
                    }
                    _ => {}
                }
                rec.last = obs;
            }
        }
    }

    /// True when `host` was never probed or not in the last 7 days.
    pub fn due(&self, host: &str, now: i64) -> bool {
        self.hosts
            .get(host)
            .is_none_or(|r| now.saturating_sub(r.last.observed_at) >= PROBE_EVERY_SECS)
    }

    pub fn get(&self, host: &str) -> Option<&HostRecord> {
        self.hosts.get(host)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn obs(host: &str, at: i64, kex: Kex) -> Observation {
        Observation {
            host: host.to_owned(),
            port: 443,
            observed_at: at,
            tls_version: Some("1.3".into()),
            kex,
            cert_key: None,
            hsts: None,
        }
    }

    pub(crate) fn pq() -> Kex {
        Kex::Pq {
            group: "X25519MLKEM768".into(),
        }
    }

    pub(crate) fn classic() -> Kex {
        Kex::Classic {
            group: "x25519".into(),
        }
    }

    fn unknown() -> Kex {
        Kex::Unknown {
            reason: "timeout".into(),
        }
    }

    const DAY: i64 = 86_400;

    #[test]
    fn history_transitions() {
        let mut h = TransportHistory::default();
        h.record(obs("a.com", 0, classic()));
        assert_eq!(h.get("a.com").unwrap().pq_since, None);
        h.record(obs("a.com", 10 * DAY, pq()));
        assert_eq!(h.get("a.com").unwrap().pq_since, Some(10 * DAY));
        // A later PQ probe keeps the first date.
        h.record(obs("a.com", 20 * DAY, pq()));
        assert_eq!(h.get("a.com").unwrap().pq_since, Some(10 * DAY));
        // Unknown keeps everything but moves the probe date.
        h.record(obs("a.com", 30 * DAY, unknown()));
        let r = h.get("a.com").unwrap();
        assert_eq!(r.pq_since, Some(10 * DAY));
        assert_eq!(r.last.kex, pq());
        assert_eq!(r.last.observed_at, 30 * DAY);
        // Back to classic clears it.
        h.record(obs("a.com", 40 * DAY, classic()));
        assert_eq!(h.get("a.com").unwrap().pq_since, None);

        // PQ on first sight: no transition.
        h.record(obs("b.com", 0, pq()));
        h.record(obs("b.com", 9 * DAY, pq()));
        assert_eq!(h.get("b.com").unwrap().pq_since, None);

        // Unknown first, then classic, then PQ.
        h.record(obs("c.com", 0, unknown()));
        h.record(obs("c.com", DAY, classic()));
        h.record(obs("c.com", 2 * DAY, pq()));
        assert_eq!(h.get("c.com").unwrap().pq_since, Some(2 * DAY));
    }

    #[test]
    fn due_window() {
        let mut h = TransportHistory::default();
        assert!(h.due("a.com", 0));
        h.record(obs("a.com", 0, classic()));
        assert!(!h.due("a.com", 6 * DAY));
        assert!(h.due("a.com", 7 * DAY));
    }
}
