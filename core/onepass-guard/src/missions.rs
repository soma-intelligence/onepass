//! Missions: the sites an AI agent may get logins filled on, persisted in a
//! signed file (`missions.json`, domain `grants`, same key as `grants.json`).
//!
//! File payload: `{ "account_id", "generation", "missions": [Mission...] }`.
//!
//! - One live mission per client id: opening a second one replaces the first.
//! - The text of the user's request never reaches the disk, only its SHA-256.
//! - Every write increments `generation`; a [`MissionStore`] remembers the
//!   highest generation it has read or written and refuses an older file (an
//!   authentic file restored after a close), treating it as holding no
//!   missions.
//! - A mission is live while `created_at <= now < expires_at`; expired
//!   missions are pruned at every write.
//! - Read-modify-write runs under an exclusive lock on `<path>.lock`, reads
//!   under a shared lock.
//! - The request text of a mission this store opened stays in this process's
//!   memory (for the agents view and the phone), never on disk, and goes when
//!   the mission ends here; after a restart there is none.

use crate::grants::GRANTS_DOMAIN;
use crate::signed::{lock_sibling, write_private_atomic};
use crate::{GuardError, LocalSigner, open_config, seal_config};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::Duration;

/// One mission. Never contains the user's request text.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Mission {
    /// Random id, 16 lowercase hex characters.
    pub id: String,
    /// Code identity of the client the mission is bound to.
    pub client_id: String,
    /// The sites (eTLD+1, lowercase) the agent may fill on.
    pub sites: Vec<String>,
    /// SHA-256 of the user's request text.
    #[serde(with = "hex32")]
    pub user_request_hash: [u8; 32],
    /// Creation time, seconds since the Unix epoch.
    pub created_at: i64,
    /// Expiry time, seconds since the Unix epoch.
    pub expires_at: i64,
    /// Where the user approved the mission (for example `mac` or `iphone`).
    pub approved_on: String,
}

impl Mission {
    /// True while the mission can be used at wall time `now`
    /// (`created_at <= now < expires_at`).
    pub fn is_live(&self, now: i64) -> bool {
        self.created_at <= now && now < self.expires_at
    }
}

/// Why a mission ended, for the audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissionEnd {
    /// The mission reached its expiry.
    Expired,
    /// The client's lease ended.
    LeaseEnded,
    /// The client was suspended.
    Suspended,
    /// The client was revoked.
    Revoked,
    /// The user stopped every agent.
    StopAll,
    /// The user closed the mission.
    ClosedByUser,
    /// A new mission of the same client replaced it.
    Replaced,
}

impl MissionEnd {
    /// The audit code of this cause.
    pub fn code(self) -> &'static str {
        match self {
            MissionEnd::Expired => "expired",
            MissionEnd::LeaseEnded => "lease_ended",
            MissionEnd::Suspended => "suspended",
            MissionEnd::Revoked => "revoked",
            MissionEnd::StopAll => "stop_all",
            MissionEnd::ClosedByUser => "closed_by_user",
            MissionEnd::Replaced => "replaced",
        }
    }
}

/// `input` as a site if it already is one: a lowercase-able eTLD+1 (by the
/// public suffix list), with no scheme, path, port or subdomain. Returns the
/// lowercase form.
pub fn site_of(input: &str) -> Option<String> {
    let lower = input.to_ascii_lowercase();
    let plain = !lower.is_empty()
        && lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if !plain {
        return None;
    }
    (psl::domain_str(&lower) == Some(lower.as_str())).then_some(lower)
}

/// The signed payload of `missions.json`.
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct MissionsFile {
    account_id: String,
    generation: u64,
    missions: Vec<Mission>,
}

impl MissionsFile {
    fn empty(account_id: &str, generation: u64) -> Self {
        MissionsFile {
            account_id: account_id.to_owned(),
            generation,
            missions: Vec::new(),
        }
    }
}

/// The missions file of one account, with the replay memory of this process.
pub struct MissionStore {
    path: PathBuf,
    account_id: String,
    generation_seen: u64,
    /// Request text by mission id, for the missions opened by this store.
    /// Memory only.
    requests: HashMap<String, String>,
}

// By hand: the request texts never reach a debug print.
impl std::fmt::Debug for MissionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MissionStore")
            .field("path", &self.path)
            .field("account_id", &self.account_id)
            .field("generation_seen", &self.generation_seen)
            .field("requests", &self.requests.len())
            .finish()
    }
}

impl MissionStore {
    /// A store for the missions file at `path`, belonging to `account_id`.
    /// Nothing is read until the first operation.
    pub fn open(path: impl Into<PathBuf>, account_id: &str) -> Self {
        MissionStore {
            path: path.into(),
            account_id: account_id.to_owned(),
            generation_seen: 0,
            requests: HashMap::new(),
        }
    }

    /// The request text of mission `mission_id`, if this store opened it and
    /// it has not ended here since. Memory only: `None` after a restart.
    pub fn request_text(&self, mission_id: &str) -> Option<&str> {
        self.requests.get(mission_id).map(String::as_str)
    }

    /// Keeps the texts of the missions still in `file` only.
    fn keep_requests_of(&mut self, file: &MissionsFile) {
        self.requests
            .retain(|id, _| file.missions.iter().any(|m| &m.id == id));
    }

    /// Opens a mission of `client_id` on `sites` (each already a site, see
    /// [`site_of`]; at least one) for `duration`, replacing the client's
    /// previous mission. Returns the new mission and the one it replaced,
    /// if that was still live. Only the hash of `user_request` is stored.
    // The brief's seven arguments plus the signer.
    #[allow(clippy::too_many_arguments)]
    pub fn open_mission(
        &mut self,
        signer: &dyn LocalSigner,
        client_id: &str,
        sites: Vec<String>,
        user_request: &str,
        duration: Duration,
        approved_on: &str,
        now: i64,
    ) -> Result<(Mission, Option<Mission>), GuardError> {
        let mut unique: Vec<String> = Vec::with_capacity(sites.len());
        for s in sites {
            if site_of(&s).as_deref() != Some(s.as_str()) {
                return Err(GuardError::Format("mission site"));
            }
            if !unique.contains(&s) {
                unique.push(s);
            }
        }
        if unique.is_empty() {
            return Err(GuardError::Format("mission sites"));
        }
        let secs = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
        let _lock = self.lock(true)?;
        let (mut file, healed) = self.load_for_write(signer)?;
        if !healed {
            self.generation_seen = self.generation_seen.max(file.generation);
        }
        let id = loop {
            let id = random_id()?;
            if !file.missions.iter().any(|m| m.id == id) {
                break id;
            }
        };
        let mission = Mission {
            id,
            client_id: client_id.to_owned(),
            sites: unique,
            user_request_hash: Sha256::digest(user_request.as_bytes()).into(),
            created_at: now,
            expires_at: now.saturating_add(secs),
            approved_on: approved_on.to_owned(),
        };
        let mut replaced = None;
        file.missions.retain(|m| {
            if m.client_id == client_id {
                if replaced.is_none() && m.is_live(now) {
                    replaced = Some(m.clone());
                }
                false
            } else {
                true
            }
        });
        file.missions.retain(|m| now < m.expires_at);
        file.missions.push(mission.clone());
        self.write(signer, &mut file)?;
        self.requests
            .insert(mission.id.clone(), user_request.to_owned());
        self.keep_requests_of(&file);
        Ok((mission, replaced))
    }

    /// The live mission of `client_id`, if any. A file that is older than one
    /// already seen (restored) holds no missions; a file that cannot be
    /// verified is an error, to be treated as no mission by the caller.
    pub fn current(
        &mut self,
        signer: &dyn LocalSigner,
        client_id: &str,
        now: i64,
    ) -> Result<Option<Mission>, GuardError> {
        let file = {
            let _lock = self.lock(false)?;
            self.read_raw(signer)?
        };
        if file.generation < self.generation_seen {
            return Ok(None);
        }
        self.generation_seen = file.generation;
        Ok(file
            .missions
            .into_iter()
            .find(|m| m.client_id == client_id && m.is_live(now)))
    }

    /// Ends the mission of `client_id` and returns it. `end` is the cause,
    /// kept by the caller for the audit log; the store only removes the
    /// mission (the file is rewritten only if one was removed).
    pub fn close(
        &mut self,
        signer: &dyn LocalSigner,
        client_id: &str,
        end: MissionEnd,
    ) -> Result<Option<Mission>, GuardError> {
        let mut removed = self.remove(signer, Some(client_id), end)?;
        Ok(removed.pop())
    }

    /// Ends every mission and returns them.
    pub fn close_all(
        &mut self,
        signer: &dyn LocalSigner,
        end: MissionEnd,
    ) -> Result<Vec<Mission>, GuardError> {
        self.remove(signer, None, end)
    }

    fn remove(
        &mut self,
        signer: &dyn LocalSigner,
        client_id: Option<&str>,
        _end: MissionEnd,
    ) -> Result<Vec<Mission>, GuardError> {
        let _lock = self.lock(true)?;
        let (mut file, healed) = self.load_for_write(signer)?;
        if !healed {
            self.generation_seen = self.generation_seen.max(file.generation);
        }
        let (gone, kept): (Vec<Mission>, Vec<Mission>) = file
            .missions
            .into_iter()
            .partition(|m| client_id.is_none_or(|c| m.client_id == c));
        file.missions = kept;
        if !gone.is_empty() || healed {
            self.write(signer, &mut file)?;
        }
        for m in &gone {
            self.requests.remove(&m.id);
        }
        self.keep_requests_of(&file);
        Ok(gone)
    }

    /// Locks `<path>.lock` (bounded wait, see `lock_sibling`).
    fn lock(&self, exclusive: bool) -> Result<File, GuardError> {
        lock_sibling(&self.path, exclusive)
    }

    /// Reads and verifies the file, without the replay check. A missing file
    /// is empty at generation 0.
    fn read_raw(&self, signer: &dyn LocalSigner) -> Result<MissionsFile, GuardError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(MissionsFile::empty(&self.account_id, 0));
            }
            Err(e) => return Err(e.into()),
        };
        let payload = open_config(signer, GRANTS_DOMAIN, &text)?;
        let file: MissionsFile =
            serde_json::from_str(&payload).map_err(|_| GuardError::Format("missions file"))?;
        if file.account_id != self.account_id {
            return Err(GuardError::Tampered("missions file of another account"));
        }
        Ok(file)
    }

    /// The file to modify. A replayed (older) file is replaced by an empty
    /// one, so nothing it holds comes back; the flag says so.
    fn load_for_write(&self, signer: &dyn LocalSigner) -> Result<(MissionsFile, bool), GuardError> {
        let file = self.read_raw(signer)?;
        if file.generation < self.generation_seen {
            return Ok((
                MissionsFile::empty(&self.account_id, self.generation_seen),
                true,
            ));
        }
        Ok((file, false))
    }

    /// Writes `file` signed with a generation above everything seen.
    fn write(
        &mut self,
        signer: &dyn LocalSigner,
        file: &mut MissionsFile,
    ) -> Result<(), GuardError> {
        file.generation = file
            .generation
            .max(self.generation_seen)
            .checked_add(1)
            .ok_or(GuardError::Format("missions generation"))?;
        let payload =
            serde_json::to_string(&*file).map_err(|_| GuardError::Format("missions file"))?;
        let sealed = seal_config(signer, GRANTS_DOMAIN, &payload)?;
        write_private_atomic(&self.path, sealed.as_bytes())?;
        self.generation_seen = file.generation;
        Ok(())
    }
}

/// A random mission id: 8 bytes as 16 lowercase hex characters.
fn random_id() -> Result<String, GuardError> {
    let mut b = [0u8; 8];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| GuardError::Format("random source"))?;
    Ok(HEXLOWER.encode(&b))
}

/// Serde adapter: a 32-byte hash as 64 lowercase hex characters.
mod hex32 {
    use super::HEXLOWER;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&HEXLOWER.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bytes = HEXLOWER
            .decode(text.as_bytes())
            .map_err(|_| D::Error::custom("hash encoding"))?;
        bytes
            .try_into()
            .map_err(|_| D::Error::custom("hash length"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestSigner;

    const T0: i64 = 1_800_000_000;
    const HOUR: Duration = Duration::from_secs(3600);
    const REQUEST: &str = "connecte-toi à GitHub";

    fn setup() -> (tempfile::TempDir, PathBuf, TestSigner) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missions.json");
        (dir, path, TestSigner::new())
    }

    fn open(
        st: &mut MissionStore,
        s: &TestSigner,
        client: &str,
        site: &str,
    ) -> (Mission, Option<Mission>) {
        st.open_mission(s, client, vec![site.to_owned()], REQUEST, HOUR, "mac", T0)
            .unwrap()
    }

    #[test]
    fn opens_and_reads_back_signed() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        let (m, replaced) = st
            .open_mission(
                &s,
                "platform:a",
                vec!["github.com".to_owned(), "gitlab.com".to_owned()],
                REQUEST,
                HOUR,
                "iphone",
                T0,
            )
            .unwrap();
        assert!(replaced.is_none());
        assert_eq!(m.id.len(), 16);
        assert_eq!(m.created_at, T0);
        assert_eq!(m.expires_at, T0 + 3600);
        assert_eq!(m.approved_on, "iphone");
        let expected: [u8; 32] = Sha256::digest(REQUEST.as_bytes()).into();
        assert_eq!(m.user_request_hash, expected);
        // Another process reads the signed file and sees the same mission.
        let mut other = MissionStore::open(&path, "acc");
        let got = other.current(&s, "platform:a", T0 + 1).unwrap().unwrap();
        assert_eq!(got, m);
        assert_eq!(got.sites, vec!["github.com", "gitlab.com"]);
        // Another client has none; another account refuses the file.
        assert_eq!(other.current(&s, "platform:b", T0 + 1).unwrap(), None);
        let mut foreign = MissionStore::open(&path, "other");
        assert!(foreign.current(&s, "platform:a", T0 + 1).is_err());
        // An edited file fails the signature.
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("signature\":\"", "signature\":\"AA")).unwrap();
        assert!(
            MissionStore::open(&path, "acc")
                .current(&s, "platform:a", T0 + 1)
                .is_err()
        );
    }

    #[test]
    fn replaces_previous_mission_of_same_client() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        let (first, _) = open(&mut st, &s, "platform:a", "github.com");
        let (second, replaced) = open(&mut st, &s, "platform:a", "gitlab.com");
        assert_eq!(replaced, Some(first.clone()));
        assert_ne!(first.id, second.id);
        let cur = st.current(&s, "platform:a", T0 + 1).unwrap().unwrap();
        assert_eq!(cur.id, second.id);
        assert_eq!(cur.sites, vec!["gitlab.com"]);
    }

    #[test]
    fn expired_mission_is_none() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        let (m, _) = open(&mut st, &s, "platform:a", "github.com");
        assert!(
            st.current(&s, "platform:a", m.expires_at - 1)
                .unwrap()
                .is_some()
        );
        assert_eq!(st.current(&s, "platform:a", m.expires_at).unwrap(), None);
        // Rolled back before its creation: not live either.
        assert_eq!(st.current(&s, "platform:a", T0 - 1).unwrap(), None);
    }

    #[test]
    fn close_returns_the_mission_and_removes_it() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        let (m, _) = open(&mut st, &s, "platform:a", "github.com");
        open(&mut st, &s, "platform:b", "gitlab.com");
        assert_eq!(
            st.close(&s, "platform:a", MissionEnd::ClosedByUser)
                .unwrap(),
            Some(m)
        );
        assert_eq!(st.current(&s, "platform:a", T0 + 1).unwrap(), None);
        assert!(st.current(&s, "platform:b", T0 + 1).unwrap().is_some());
        assert_eq!(
            st.close(&s, "platform:a", MissionEnd::ClosedByUser)
                .unwrap(),
            None
        );
    }

    #[test]
    fn close_all_ends_every_client() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        open(&mut st, &s, "platform:a", "github.com");
        open(&mut st, &s, "platform:b", "gitlab.com");
        assert_eq!(st.close_all(&s, MissionEnd::StopAll).unwrap().len(), 2);
        assert_eq!(st.current(&s, "platform:a", T0 + 1).unwrap(), None);
        assert_eq!(st.current(&s, "platform:b", T0 + 1).unwrap(), None);
        assert!(st.close_all(&s, MissionEnd::StopAll).unwrap().is_empty());
    }

    #[test]
    fn restored_older_file_does_not_reopen_closed_mission() {
        let (d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        open(&mut st, &s, "platform:a", "github.com");
        let saved = d.path().join("saved.json");
        fs::copy(&path, &saved).unwrap();
        st.close(&s, "platform:a", MissionEnd::ClosedByUser)
            .unwrap();
        fs::copy(&saved, &path).unwrap();
        // The process that saw the closed file refuses the restored copy.
        assert_eq!(st.current(&s, "platform:a", T0 + 1).unwrap(), None);
        // A write over the restored file heals it.
        open(&mut st, &s, "platform:b", "gitlab.com");
        assert_eq!(st.current(&s, "platform:a", T0 + 1).unwrap(), None);
        assert!(st.current(&s, "platform:b", T0 + 1).unwrap().is_some());
    }

    #[test]
    fn request_text_never_on_disk() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        open(&mut st, &s, "platform:a", "github.com");
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("GitHub"));
        assert!(!raw.contains("connecte"));
        let payload = open_config(&s, GRANTS_DOMAIN, &raw).unwrap();
        assert!(!payload.contains("GitHub"));
        assert!(payload.contains(&HEXLOWER.encode(&Sha256::digest(REQUEST.as_bytes()))));
    }

    #[test]
    fn request_text_stays_in_memory_until_the_mission_ends() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        let (a, _) = open(&mut st, &s, "platform:a", "github.com");
        assert_eq!(st.request_text(&a.id), Some(REQUEST));
        assert!(!format!("{st:?}").contains("GitHub"));
        // Replaced: the old text goes, the new one is there.
        let (a2, _) = open(&mut st, &s, "platform:a", "gitlab.com");
        assert_eq!(st.request_text(&a.id), None);
        assert_eq!(st.request_text(&a2.id), Some(REQUEST));
        // Another process (or this one after a restart) has none.
        assert_eq!(MissionStore::open(&path, "acc").request_text(&a2.id), None);
        // Closed: gone.
        st.close(&s, "platform:a", MissionEnd::ClosedByUser)
            .unwrap();
        assert_eq!(st.request_text(&a2.id), None);
        let (b, _) = open(&mut st, &s, "platform:b", "github.com");
        st.close_all(&s, MissionEnd::StopAll).unwrap();
        assert_eq!(st.request_text(&b.id), None);
    }

    #[test]
    fn bad_sites_are_refused() {
        let (_d, path, s) = setup();
        let mut st = MissionStore::open(&path, "acc");
        for bad in [
            vec![],
            vec!["www.github.com".to_owned()],
            vec!["GitHub.com".to_owned()],
        ] {
            assert!(
                st.open_mission(&s, "platform:a", bad, REQUEST, HOUR, "mac", T0)
                    .is_err()
            );
        }
        assert!(!path.exists());
    }

    #[test]
    fn site_of_rules() {
        assert_eq!(site_of("github.com").as_deref(), Some("github.com"));
        assert_eq!(site_of("GitHub.com").as_deref(), Some("github.com"));
        assert_eq!(site_of("bbc.co.uk").as_deref(), Some("bbc.co.uk"));
        assert_eq!(site_of("www.github.com"), None);
        assert_eq!(site_of("https://github.com"), None);
        assert_eq!(site_of("github.com/login"), None);
        assert_eq!(site_of("github.com:443"), None);
        assert_eq!(site_of("co.uk"), None);
        assert_eq!(site_of(""), None);
    }
}
