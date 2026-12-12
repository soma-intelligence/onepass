//! Watchtower check 18, transport encryption (spec 2026-12-04, Part A).
//!
//! The app moves the bytes: it sends [`transport_client_hello`] on a plain
//! TCP connection to the site, feeds what comes back to [`transport_parse`]
//! until it is `complete`, adds what its own TLS connection saw, and records
//! the observations with `Session::transport_record`. The history stays on
//! the device, sealed for the account; the app keeps the blob in a file.

use std::collections::BTreeSet;

use onepass_core::Id;
use onepass_core::watchtower::TransportHistory;
use onepass_core::watchtower::transport::observe::{Kex, Observation, kex_of, probe_targets};
use onepass_core::watchtower::transport::{
    Parsed, client_hello, client_hello_classic, parse_server_hello,
};

use crate::convert::parse_id;
use crate::error::OnePassError;
use crate::session::Session;

/// The server's first flight, as far as it goes.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FfiServerHello {
    /// False only while more bytes are needed.
    pub complete: bool,
    /// `pq`, `classic` or `unknown`.
    pub kex_state: String,
    /// The group (`X25519MLKEM768`, `x25519`, `tls1.2`), when known.
    pub group: Option<String>,
    /// `"1.3"`, `"1.2"`...
    pub tls_version: Option<String>,
    /// Why the verdict is `unknown` (`alert:40`, `malformed`).
    pub reason: Option<String>,
}

/// One site to probe.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FfiProbeTarget {
    pub host: String,
    pub port: u16,
}

/// A ClientHello for `host`. `offer_pq` false gives the small classic
/// fallback, sent when the first one got no usable answer.
#[uniffi::export]
pub fn transport_client_hello(host: String, offer_pq: bool) -> Result<Vec<u8>, OnePassError> {
    let out = if offer_pq {
        client_hello(&host)
    } else {
        client_hello_classic(&host)
    };
    out.map_err(|_| OnePassError::InvalidInput {
        what: "probe_host".to_owned(),
    })
}

/// Reads everything received so far from the server.
#[uniffi::export]
pub fn transport_parse(bytes: Vec<u8>) -> FfiServerHello {
    let parsed = parse_server_hello(&bytes);
    let tls_version = match &parsed {
        Parsed::Hello(i) => Some(i.version.label().into_owned()),
        _ => None,
    };
    let (kex_state, group, reason) = match kex_of(&parsed) {
        Kex::Pq { group } => ("pq", Some(group), None),
        Kex::Classic { group } => ("classic", Some(group), None),
        Kex::Unknown { reason } => ("unknown", None, Some(reason)),
    };
    FfiServerHello {
        complete: parsed != Parsed::Incomplete,
        kex_state: kex_state.to_owned(),
        group,
        tls_version,
        reason,
    }
}

fn bad(what: &str) -> OnePassError {
    OnePassError::InvalidInput {
        what: what.to_owned(),
    }
}

#[uniffi::export]
impl Session {
    /// The sites the probe contacts: hosts of every Login of the vaults but
    /// `excluded_vault_ids`, without local or private names.
    pub fn transport_probe_targets(
        &self,
        excluded_vault_ids: Vec<String>,
    ) -> Result<Vec<FfiProbeTarget>, OnePassError> {
        let excluded = excluded_vault_ids
            .iter()
            .map(|id| parse_id(id))
            .collect::<Result<BTreeSet<Id>, _>>()?;
        let items = self.with(|repo| {
            let mut out = Vec::new();
            for vault in repo.vaults()? {
                if !excluded.contains(&vault.id) {
                    out.extend(repo.items(&vault)?);
                }
            }
            Ok(out)
        })?;
        let active: Vec<_> = items
            .iter()
            .filter(|i| i.trashed_at.is_none() && !i.archived)
            .collect();
        Ok(probe_targets(&active)
            .into_iter()
            .map(|(host, port)| FfiProbeTarget { host, port })
            .collect())
    }

    /// Folds `observations_json` (a JSON array of observations) into the
    /// sealed history `sealed` (`None` or unreadable: empty) and returns the
    /// new sealed history.
    pub fn transport_record(
        &self,
        sealed: Option<Vec<u8>>,
        observations_json: Vec<u8>,
    ) -> Result<Vec<u8>, OnePassError> {
        let observations: Vec<Observation> = serde_json::from_slice(&observations_json)
            .map_err(|_| bad("transport_observations"))?;
        self.with(|repo| {
            let mut history = sealed
                .as_deref()
                .map(|b| repo.open_transport_history(b))
                .unwrap_or_default();
            for obs in observations.clone() {
                history.record(obs);
            }
            Ok(repo.seal_transport_history(&history)?)
        })
    }

    /// The hosts of `hosts` not probed in the last 7 days (`now`: unix
    /// seconds).
    pub fn transport_due(
        &self,
        sealed: Option<Vec<u8>>,
        hosts: Vec<String>,
        now: i64,
    ) -> Result<Vec<String>, OnePassError> {
        let history = self.open_history(sealed.as_deref())?;
        Ok(hosts.into_iter().filter(|h| history.due(h, now)).collect())
    }
}

impl Session {
    pub(crate) fn open_history(
        &self,
        sealed: Option<&[u8]>,
    ) -> Result<TransportHistory, OnePassError> {
        match sealed {
            None => Ok(TransportHistory::default()),
            Some(b) => self.with(|repo| Ok(repo.open_transport_history(b))),
        }
    }
}
