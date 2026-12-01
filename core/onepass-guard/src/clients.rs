//! Signed registry of paired clients (`clients.json`, domain `clients`).
//!
//! The registry carries a `generation` counter. Each save increments it, and a
//! [`ClientRegistryLoader`] remembers the highest generation it has accepted,
//! so a long-running server refuses an older (authentic) registry replayed
//! while it runs. After a restart that memory is gone: replaying an older
//! registry then is out of scope (same limit as the MCP policy).

use crate::approval::Surface;
use crate::signed::{lock_sibling, write_private_atomic};
use crate::{GuardError, LocalSigner, open_config, seal_config};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

/// Signature domain of the client registry.
pub const CLIENTS_DOMAIN: &[u8] = b"clients";

/// One paired client. Never contains secrets.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientRecord {
    /// Code identity string (`platform:...`, `team:...:...`, `adhoc:...`,
    /// `unsigned:...`).
    pub id: String,
    /// The surface the client is paired for.
    pub surface: Surface,
    /// Human label chosen at pairing.
    pub label: String,
    /// The verified code identity, as JSON (opaque to this crate).
    pub code: serde_json::Value,
    /// Pairing time, seconds since the Unix epoch.
    pub paired_at: i64,
    /// MCP only: vault id to allowed scopes.
    #[serde(default)]
    pub mcp_scopes: Option<BTreeMap<String, BTreeSet<String>>>,
    /// SSH only: allowed key fingerprints, `None` = all keys.
    #[serde(default)]
    pub ssh_keys: Option<BTreeSet<String>>,
    /// Start of the lease in force (pairing or last renewal), seconds since
    /// the Unix epoch. Absent for records paired before leases existed:
    /// omitted when absent, so those records keep their exact bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_granted_at: Option<i64>,
    /// End of the lease (agent identity spec 3.1). `None`: a record paired
    /// before leases existed, which never expires until a lease is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<i64>,
}

/// Where the lease of a paired client stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseState {
    /// Paired before leases existed: no end.
    Unbounded,
    /// Valid until `expires_at`.
    Active {
        /// End of the lease.
        expires_at: i64,
    },
    /// Ended at `expired_at`: every call is refused until a renewal.
    Expired {
        /// When it ended.
        expired_at: i64,
    },
}

impl LeaseState {
    /// True unless the lease has ended.
    pub fn is_usable(self) -> bool {
        !matches!(self, LeaseState::Expired { .. })
    }
}

impl ClientRecord {
    /// The lease at `now`. A lease ends at `expires_at` itself.
    pub fn lease_state(&self, now: i64) -> LeaseState {
        match self.lease_expires_at {
            None => LeaseState::Unbounded,
            Some(end) if now >= end => LeaseState::Expired { expired_at: end },
            Some(end) => LeaseState::Active { expires_at: end },
        }
    }

    /// When the lease in force started: the renewal, else the pairing.
    pub fn lease_start(&self) -> i64 {
        self.lease_granted_at.unwrap_or(self.paired_at)
    }

    /// A new lease of `secs` seconds from `now` (pairing or renewal).
    pub fn grant_lease(&mut self, now: i64, secs: i64) {
        self.lease_granted_at = Some(now);
        self.lease_expires_at = Some(now.saturating_add(secs.max(1)));
    }

    /// Ends the lease at `now` (suspension, kill switch). An already
    /// expired lease keeps its earlier end.
    pub fn expire_lease(&mut self, now: i64) {
        let end = self.lease_expires_at.map_or(now, |e| e.min(now));
        self.lease_expires_at = Some(end);
    }
}

/// An unpairing pushed to running servers: records of `client_id` paired at
/// or before `at` are ignored by a server that was told.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Unpaired {
    /// Code identity of the unpaired client.
    pub client_id: String,
    /// Unpairing time, seconds since the Unix epoch.
    pub at: i64,
}

/// The registry of paired clients of one account.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientRegistry {
    /// The account the registry belongs to.
    pub account_id: String,
    /// Incremented by every save.
    pub generation: u64,
    /// Paired clients.
    pub clients: Vec<ClientRecord>,
}

impl ClientRegistry {
    /// An empty registry at generation 0.
    pub fn empty(account_id: &str) -> Self {
        ClientRegistry {
            account_id: account_id.to_owned(),
            generation: 0,
            clients: Vec::new(),
        }
    }

    /// Removes every record of `id` (all surfaces) and returns what to push
    /// to running servers, even when the registry read had no record of `id`
    /// (it may have been restored to hide one). `at` is the later of `now`
    /// and the newest `paired_at` removed, so every removed record is
    /// covered.
    pub fn unpair(&mut self, id: &str, now: i64) -> Unpaired {
        let newest = self
            .clients
            .iter()
            .filter(|c| c.id == id)
            .map(|c| c.paired_at)
            .max();
        self.clients.retain(|c| c.id != id);
        Unpaired {
            client_id: id.to_owned(),
            at: newest.map_or(now, |p| p.max(now)),
        }
    }

    /// The client paired for `surface` with code identity `id`.
    pub fn find(&self, surface: Surface, id: &str) -> Option<&ClientRecord> {
        self.clients
            .iter()
            .find(|c| c.surface == surface && c.id == id)
    }
}

/// Reads and verifies the registry at `path`. A missing file gives an empty
/// registry at generation 0. A registry of another account is refused.
pub fn load_clients(
    path: &Path,
    signer: &dyn LocalSigner,
    account_id: &str,
) -> Result<ClientRegistry, GuardError> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ClientRegistry::empty(account_id)),
        Err(e) => return Err(e.into()),
    };
    let payload = open_config(signer, CLIENTS_DOMAIN, &text)?;
    let reg: ClientRegistry =
        serde_json::from_str(&payload).map_err(|_| GuardError::Format("client registry"))?;
    if reg.account_id != account_id {
        return Err(GuardError::Tampered("client registry of another account"));
    }
    Ok(reg)
}

/// Whether the registry at `path` lists `id` for `surface`, read WITHOUT
/// checking its signature (nothing can while the app is locked). A hint
/// only: it decides whether the locked app asks the phone at all, never
/// what a client may do (the server reads the verified registry at every
/// call). A missing or unreadable file lists nobody.
pub fn listed_unverified(path: &Path, surface: Surface, id: &str) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|text| crate::signed::unverified_payload(&text))
        .and_then(|payload| serde_json::from_str::<ClientRegistry>(&payload).ok())
        .is_some_and(|reg| reg.find(surface, id).is_some())
}

/// Writes `reg` signed, atomically, with mode 0600, under an exclusive lock
/// on `<path>.lock`. Inside the lock the file on disk is read again and the
/// new generation is one above the highest of the disk, `reg` and `floor`,
/// so two writers never produce two registries with the same generation. An
/// untrusted file on disk is overwritten (it counts as generation 0).
pub fn save_clients(
    path: &Path,
    signer: &dyn LocalSigner,
    reg: &mut ClientRegistry,
) -> Result<(), GuardError> {
    save_above(path, signer, reg, 0)
}

fn save_above(
    path: &Path,
    signer: &dyn LocalSigner,
    reg: &mut ClientRegistry,
    floor: u64,
) -> Result<(), GuardError> {
    let _lock = lock_sibling(path, true)?;
    // A file that cannot be trusted (bad signature, format, other account)
    // carries no generation worth keeping: it is replaced, from the floors
    // known here. A running server whose floor is higher refuses the result
    // until notified, which fails closed.
    let disk = match load_clients(path, signer, &reg.account_id) {
        Ok(r) => r.generation,
        Err(GuardError::Io(kind)) => return Err(GuardError::Io(kind)),
        Err(_) => 0,
    };
    let generation = disk
        .max(reg.generation)
        .max(floor)
        .checked_add(1)
        .ok_or(GuardError::Format("client registry generation"))?;
    let mut next = reg.clone();
    next.generation = generation;
    let payload =
        serde_json::to_string(&next).map_err(|_| GuardError::Format("client registry"))?;
    let sealed = seal_config(signer, CLIENTS_DOMAIN, &payload)?;
    write_private_atomic(path, sealed.as_bytes())?;
    reg.generation = generation;
    Ok(())
}

/// Loads the registry and refuses one older than the highest generation this
/// loader has accepted (replay while the process runs).
#[derive(Debug, Default)]
pub struct ClientRegistryLoader {
    /// Highest generation accepted so far.
    pub generation_seen: u64,
    /// Unpairings pushed by control notifications: client id to the latest
    /// unpairing time.
    unpaired: HashMap<String, i64>,
    /// Suspensions of one client, remembered in memory: client id to the
    /// latest suspension time.
    suspended: HashMap<String, i64>,
    /// The latest suspension of every client (the kill switch).
    suspended_all: Option<i64>,
    /// Renewals made by this process after the latest suspension: client
    /// id to the renewal's lease start. A record whose lease starts there
    /// (or later) is the renewed one, even within the second of the
    /// suspension; an older record (a restored file) stays suspended.
    renewed: HashMap<String, i64>,
}

impl ClientRegistryLoader {
    /// A loader that has seen nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Like [`load_clients`], plus the replay check.
    pub fn load(
        &mut self,
        path: &Path,
        signer: &dyn LocalSigner,
        account_id: &str,
    ) -> Result<ClientRegistry, GuardError> {
        let reg = load_clients(path, signer, account_id)?;
        if reg.generation < self.generation_seen {
            return Err(GuardError::Tampered(
                "client registry older than one already seen",
            ));
        }
        self.generation_seen = reg.generation;
        let mut reg = reg;
        reg.clients.retain(|c| match self.unpaired.get(&c.id) {
            Some(at) => c.paired_at > *at,
            None => true,
        });
        for c in &mut reg.clients {
            let renewed = self
                .renewed
                .get(&c.id)
                .is_some_and(|r| c.lease_start() >= *r);
            if !renewed
                && let Some(at) = self.suspension_of(&c.id)
                && c.lease_start() <= at
            {
                c.expire_lease(at);
            }
        }
        Ok(reg)
    }

    /// The latest suspension that covers `id`, if any.
    fn suspension_of(&self, id: &str) -> Option<i64> {
        match (self.suspended.get(id).copied(), self.suspended_all) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    /// Remembers a suspension made at `at`, of `client` or of every client
    /// (`None`, the kill switch): a record whose lease started at or before
    /// `at` loads expired, even from a registry restored on disk while the
    /// process runs. Only a renewal after `at` brings the client back.
    pub fn apply_suspensions(&mut self, at: i64, client: Option<&str>) {
        match client {
            Some(id) => {
                let e = self.suspended.entry(id.to_owned()).or_insert(at);
                *e = (*e).max(at);
                self.renewed.remove(id);
            }
            None => {
                self.suspended_all = Some(self.suspended_all.map_or(at, |a| a.max(at)));
                self.renewed.clear();
            }
        }
    }

    /// Remembers that this process renewed `client` with a lease starting
    /// at `lease_start`, after every suspension it knows: that record loads
    /// with its lease (see `renewed`).
    pub fn note_renewal(&mut self, client: &str, lease_start: i64) {
        self.renewed.insert(client.to_owned(), lease_start);
    }

    /// Like [`save_clients`], also above the highest generation this loader
    /// has seen; the floor then follows the written generation.
    pub fn save(
        &mut self,
        path: &Path,
        signer: &dyn LocalSigner,
        reg: &mut ClientRegistry,
    ) -> Result<(), GuardError> {
        save_above(path, signer, reg, self.generation_seen)?;
        self.generation_seen = self.generation_seen.max(reg.generation);
        Ok(())
    }

    /// Raises the replay floor to `generation` (never lowers it). Called when
    /// a signed control notification announces a newer registry.
    pub fn raise_floor(&mut self, generation: u64) {
        self.generation_seen = self.generation_seen.max(generation);
    }

    /// Applies a verified control notification: raises the floor and
    /// remembers each unpairing, so a restored or laundered registry cannot
    /// bring the client back; only a record paired later than the unpairing
    /// (a genuine re-pairing) is accepted again.
    pub fn apply_unpairs(&mut self, generation: u64, unpaired: &[Unpaired]) {
        self.raise_floor(generation);
        for u in unpaired {
            let e = self.unpaired.entry(u.client_id.clone()).or_insert(u.at);
            *e = (*e).max(u.at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestSigner;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn record(id: &str, surface: Surface) -> ClientRecord {
        ClientRecord {
            id: id.to_owned(),
            surface,
            label: "test client".to_owned(),
            code: serde_json::json!({"kind": "platform", "identifier": "com.example.tool"}),
            paired_at: 1_800_000_000,
            mcp_scopes: Some(BTreeMap::from([(
                "vault-1".to_owned(),
                BTreeSet::from(["metadata".to_owned(), "use".to_owned()]),
            )])),
            ssh_keys: None,
            lease_granted_at: None,
            lease_expires_at: None,
        }
    }

    #[test]
    fn a_record_without_lease_keeps_its_bytes() {
        let r = record("platform:a", Surface::Mcp);
        let text = serde_json::to_string(&r).unwrap();
        assert!(!text.contains("lease"));
        let back: ClientRecord = serde_json::from_str(&text).unwrap();
        assert_eq!(back, r);
        assert_eq!(r.lease_state(i64::MAX), LeaseState::Unbounded);
    }

    #[test]
    fn a_lease_ends_at_its_end() {
        let mut r = record("platform:a", Surface::Mcp);
        r.grant_lease(100, 50);
        assert_eq!(r.lease_state(149), LeaseState::Active { expires_at: 150 });
        assert_eq!(r.lease_state(150), LeaseState::Expired { expired_at: 150 });
        assert!(!r.lease_state(150).is_usable());
        let text = serde_json::to_string(&r).unwrap();
        let back: ClientRecord = serde_json::from_str(&text).unwrap();
        assert_eq!(back.lease_expires_at, Some(150));
        assert_eq!(back.lease_start(), 100);
        // Expiring keeps an earlier end.
        r.expire_lease(120);
        assert_eq!(r.lease_expires_at, Some(120));
        r.expire_lease(130);
        assert_eq!(r.lease_expires_at, Some(120));
    }

    #[test]
    fn a_suspension_survives_a_restored_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        let mut reg = ClientRegistry::empty("acc");
        let mut a = record("platform:a", Surface::Mcp);
        a.grant_lease(1_000, 10_000);
        // Paired before the suspensions below (no lease: it starts at pairing).
        let mut b = record("platform:b", Surface::Mcp);
        b.paired_at = 500;
        reg.clients.push(a);
        reg.clients.push(b);
        let mut loader = ClientRegistryLoader::new();
        loader.save(&path, &s, &mut reg).unwrap();
        // The old file stays on disk (restored): the memory still wins.
        loader.apply_suspensions(2_000, Some("platform:a"));
        let seen = loader.load(&path, &s, "acc").unwrap();
        let a = seen.find(Surface::Mcp, "platform:a").unwrap();
        assert_eq!(
            a.lease_state(2_000),
            LeaseState::Expired { expired_at: 2_000 }
        );
        let b = seen.find(Surface::Mcp, "platform:b").unwrap();
        assert_eq!(b.lease_state(2_000), LeaseState::Unbounded);
        // The kill switch covers every client, unbounded ones included.
        loader.apply_suspensions(3_000, None);
        let seen = loader.load(&path, &s, "acc").unwrap();
        let b = seen.find(Surface::Mcp, "platform:b").unwrap();
        assert!(!b.lease_state(3_000).is_usable());
        // A renewal after the suspension brings a client back.
        let mut reg = seen.clone();
        reg.clients
            .iter_mut()
            .find(|c| c.id == "platform:a")
            .unwrap()
            .grant_lease(3_500, 10_000);
        loader.save(&path, &s, &mut reg).unwrap();
        let seen = loader.load(&path, &s, "acc").unwrap();
        let a = seen.find(Surface::Mcp, "platform:a").unwrap();
        assert!(a.lease_state(3_600).is_usable());
        // Suspended and renewed in the same second: the renewal wins, but
        // only for the renewed record.
        loader.apply_suspensions(4_000, None);
        let mut reg = loader.load(&path, &s, "acc").unwrap();
        let old = reg.clone();
        reg.clients
            .iter_mut()
            .find(|c| c.id == "platform:a")
            .unwrap()
            .grant_lease(4_000, 10_000);
        loader.save(&path, &s, &mut reg).unwrap();
        loader.note_renewal("platform:a", 4_000);
        let seen = loader.load(&path, &s, "acc").unwrap();
        assert!(
            seen.find(Surface::Mcp, "platform:a")
                .unwrap()
                .lease_state(4_000)
                .is_usable()
        );
        assert!(
            !seen
                .find(Surface::Mcp, "platform:b")
                .unwrap()
                .lease_state(4_000)
                .is_usable()
        );
        // The record from before the renewal stays suspended.
        let a = old.find(Surface::Mcp, "platform:a").unwrap();
        assert!(a.lease_start() < 4_000);
    }

    #[test]
    fn missing_registry_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let reg =
            load_clients(&dir.path().join("clients.json"), &TestSigner::new(), "acc").unwrap();
        assert_eq!(reg, ClientRegistry::empty("acc"));
    }

    #[test]
    fn registry_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        let mut reg = ClientRegistry::empty("acc");
        reg.clients
            .push(record("platform:com.example.tool", Surface::Mcp));
        save_clients(&path, &s, &mut reg).unwrap();
        let back = load_clients(&path, &s, "acc").unwrap();
        assert_eq!(back, reg);
        assert!(
            back.find(Surface::Mcp, "platform:com.example.tool")
                .is_some()
        );
        assert!(
            back.find(Surface::Ssh, "platform:com.example.tool")
                .is_none()
        );
        assert!(
            back.find(Surface::Mcp, "platform:com.example.other")
                .is_none()
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn listed_unverified_reads_a_locked_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        assert!(!listed_unverified(
            &path,
            Surface::Mcp,
            "platform:com.example.tool"
        ));
        let mut reg = ClientRegistry::empty("acc");
        reg.clients
            .push(record("platform:com.example.tool", Surface::Mcp));
        save_clients(&path, &TestSigner::new(), &mut reg).unwrap();
        assert!(listed_unverified(
            &path,
            Surface::Mcp,
            "platform:com.example.tool"
        ));
        assert!(!listed_unverified(
            &path,
            Surface::Ssh,
            "platform:com.example.tool"
        ));
        assert!(!listed_unverified(
            &path,
            Surface::Mcp,
            "platform:com.example.other"
        ));
        fs::write(&path, "not a registry").unwrap();
        assert!(!listed_unverified(
            &path,
            Surface::Mcp,
            "platform:com.example.tool"
        ));
    }

    #[test]
    fn registry_tamper_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        let mut reg = ClientRegistry::empty("acc");
        reg.clients
            .push(record("platform:com.example.tool", Surface::Mcp));
        save_clients(&path, &s, &mut reg).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let edited = text.replace("com.example.tool", "com.example.evil");
        assert_ne!(edited, text);
        fs::write(&path, edited).unwrap();
        assert_eq!(load_clients(&path, &s, "acc"), Err(GuardError::Signature));
        // A registry signed by another key is refused too.
        save_clients(&path, &s, &mut reg).unwrap();
        assert_eq!(
            load_clients(&path, &TestSigner([9u8; 32]), "acc"),
            Err(GuardError::Signature)
        );
    }

    #[test]
    fn registry_of_other_account_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        save_clients(&path, &s, &mut ClientRegistry::empty("other")).unwrap();
        assert!(matches!(
            load_clients(&path, &s, "acc"),
            Err(GuardError::Tampered(_))
        ));
    }

    #[test]
    fn registry_generation_increments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        let mut reg = ClientRegistry::empty("acc");
        save_clients(&path, &s, &mut reg).unwrap();
        assert_eq!(reg.generation, 1);
        let mut back = load_clients(&path, &s, "acc").unwrap();
        assert_eq!(back.generation, 1);
        save_clients(&path, &s, &mut back).unwrap();
        assert_eq!(load_clients(&path, &s, "acc").unwrap().generation, 2);
    }

    #[test]
    fn older_registry_replay_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        let mut reg = ClientRegistry::empty("acc");
        reg.clients
            .push(record("platform:com.example.tool", Surface::Mcp));
        save_clients(&path, &s, &mut reg).unwrap();
        let old = fs::read(&path).unwrap();

        // Unpair: generation 2, no clients.
        reg.clients.clear();
        save_clients(&path, &s, &mut reg).unwrap();

        let mut loader = ClientRegistryLoader::new();
        assert!(loader.load(&path, &s, "acc").unwrap().clients.is_empty());
        assert_eq!(loader.generation_seen, 2);

        // The older, authentic registry is put back: refused.
        fs::write(&path, &old).unwrap();
        assert!(matches!(
            loader.load(&path, &s, "acc"),
            Err(GuardError::Tampered(_))
        ));
        // Deleting the file is a replay of generation 0: refused as well.
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            loader.load(&path, &s, "acc"),
            Err(GuardError::Tampered(_))
        ));
        // A fresh loader (process restart) accepts the old one (documented).
        fs::write(&path, &old).unwrap();
        assert_eq!(
            ClientRegistryLoader::new()
                .load(&path, &s, "acc")
                .unwrap()
                .generation,
            1
        );
    }

    #[test]
    fn two_loaders_saving_in_turn_never_fork() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        let mut l1 = ClientRegistryLoader::new();
        let mut l2 = ClientRegistryLoader::new();
        let mut r1 = l1.load(&path, &s, "acc").unwrap();
        let mut r2 = l2.load(&path, &s, "acc").unwrap();
        r1.clients.push(record("platform:one", Surface::Mcp));
        r2.clients.push(record("platform:two", Surface::Ssh));
        l1.save(&path, &s, &mut r1).unwrap();
        assert_eq!(r1.generation, 1);
        // r2 still says generation 0: the save goes above the disk.
        l2.save(&path, &s, &mut r2).unwrap();
        assert_eq!(r2.generation, 2);
        assert_eq!(l2.generation_seen, 2);
        let back = l1.load(&path, &s, "acc").unwrap();
        assert_eq!(back.generation, 2);
        assert!(back.find(Surface::Ssh, "platform:two").is_some());
        // The free function also goes above the disk.
        let mut stale = ClientRegistry::empty("acc");
        save_clients(&path, &s, &mut stale).unwrap();
        assert_eq!(stale.generation, 3);
        // A loader with a raised floor writes above it.
        let mut l3 = ClientRegistryLoader::new();
        l3.raise_floor(10);
        l3.raise_floor(4);
        assert_eq!(l3.generation_seen, 10);
        assert!(matches!(
            l3.load(&path, &s, "acc"),
            Err(GuardError::Tampered(_))
        ));
        l3.save(&path, &s, &mut stale).unwrap();
        assert_eq!(stale.generation, 11);
        assert_eq!(l3.load(&path, &s, "acc").unwrap().generation, 11);
    }

    #[test]
    fn pushed_unpair_holds_against_laundering_and_allows_repair() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        let mut reg = ClientRegistry::empty("acc");
        let mut rec = record("platform:a", Surface::Mcp);
        rec.paired_at = 1_000;
        reg.clients.push(rec.clone());
        save_clients(&path, &s, &mut reg).unwrap();
        let paired = fs::read(&path).unwrap();
        let mut server = ClientRegistryLoader::new();
        assert!(
            server
                .load(&path, &s, "acc")
                .unwrap()
                .find(Surface::Mcp, "platform:a")
                .is_some()
        );

        let u = reg.unpair("platform:a", 2_000);
        assert_eq!(u.at, 2_000);
        // Absent: still pushed. A record paired later than `now` sets `at`.
        assert_eq!(reg.unpair("platform:a", 2_000).at, 2_000);
        let mut future = ClientRegistry::empty("acc");
        let mut r = record("platform:f", Surface::Ssh);
        r.paired_at = 5_000;
        future.clients.push(r);
        assert_eq!(future.unpair("platform:f", 2_000).at, 5_000);
        assert!(future.clients.is_empty());
        save_clients(&path, &s, &mut reg).unwrap();
        server.apply_unpairs(reg.generation, std::slice::from_ref(&u));

        // Restored, then laundered by a fresh save at the same generation.
        fs::write(&path, &paired).unwrap();
        let mut laundered = load_clients(&path, &s, "acc").unwrap();
        save_clients(&path, &s, &mut laundered).unwrap();
        assert_eq!(laundered.generation, reg.generation);
        assert!(
            server
                .load(&path, &s, "acc")
                .unwrap()
                .find(Surface::Mcp, "platform:a")
                .is_none()
        );

        // A genuine re-pairing, later than the unpairing, is accepted.
        let mut again = load_clients(&path, &s, "acc").unwrap();
        again.clients.clear();
        rec.paired_at = 2_001;
        again.clients.push(rec);
        save_clients(&path, &s, &mut again).unwrap();
        assert!(
            server
                .load(&path, &s, "acc")
                .unwrap()
                .find(Surface::Mcp, "platform:a")
                .is_some()
        );
    }

    #[test]
    fn unpair_pushed_even_when_the_registry_read_hid_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.json");
        let s = TestSigner::new();
        // F0: without C. F1: with C.
        let mut reg = ClientRegistry::empty("acc");
        reg.clients.push(record("platform:other", Surface::Mcp));
        save_clients(&path, &s, &mut reg).unwrap();
        let f0 = fs::read(&path).unwrap();
        let mut rec = record("platform:c", Surface::Mcp);
        rec.paired_at = 1_000;
        reg.clients.push(rec);
        save_clients(&path, &s, &mut reg).unwrap();
        let f1 = fs::read(&path).unwrap();
        let mut server = ClientRegistryLoader::new();
        assert!(
            server
                .load(&path, &s, "acc")
                .unwrap()
                .find(Surface::Mcp, "platform:c")
                .is_some()
        );

        // F0 restored before the unpairing: the command does not see C.
        fs::write(&path, &f0).unwrap();
        let mut seen = load_clients(&path, &s, "acc").unwrap();
        assert!(seen.find(Surface::Mcp, "platform:c").is_none());
        let u = seen.unpair("platform:c", 2_000);
        save_clients(&path, &s, &mut seen).unwrap();
        server.apply_unpairs(seen.generation, std::slice::from_ref(&u));

        // F1 restored after (same generation as the command's write).
        fs::write(&path, &f1).unwrap();
        let back = server.load(&path, &s, "acc").unwrap();
        assert!(back.find(Surface::Mcp, "platform:c").is_none());
        assert!(back.find(Surface::Mcp, "platform:other").is_some());
    }
}
