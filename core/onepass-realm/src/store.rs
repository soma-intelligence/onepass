//! The realm's durable state: an append-only journal of sealed entries.
//!
//! File `journal.bin`: `"OPRJ02\0\0"` then, per entry, `u32 BE length ||
//! nonce(12) || AES-256-GCM(postcard(Entry))`. The nonce is the entry's
//! generation (8 bytes BE) and 4 random bytes; the associated data is a
//! fixed domain, so an entry cannot be moved between realms with other
//! state keys. Each entry carries its generation, which must follow the
//! previous one by exactly 1: dropping or reordering a middle entry fails
//! the replay, and dropping the tail is caught by the [`Anchor`].
//!
//! Every change is written and fsynced, then the anchor is advanced, and
//! only then does the caller answer (count before evaluate, spec 6). Any
//! failure poisons the store: the server stops answering until restart,
//! which replays the journal. A crash between the journal write and the
//! anchor leaves the journal at most one generation ahead, which is fine.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use onepass_core::crypto::sign::HybridVerifyingKey;
use onepass_core::guarded_kit::realm::{GuardRecord, RealmStore};
use onepass_core::guarded_kit::wire::GuardId;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::anchor::Anchor;

/// Journal format 02: hybrid owner keys (01 held Ed25519 keys alone).
const MAGIC: &[u8; 8] = b"OPRJ02\0\0";
const AAD: &[u8] = b"onepass/realm/journal/v1";
/// Largest sealed entry accepted at replay (a snapshot of many records).
const MAX_ENTRY: usize = 256 * 1024 * 1024;
/// Rewrite the journal as one snapshot after this many entries.
const COMPACT_AFTER: u64 = 50_000;

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// The journal is older than the anchor: the disk was rolled back.
    Rollback {
        journal: u64,
        anchor: u64,
    },
    /// An entry did not open, or the generations are not contiguous.
    Corrupt(&'static str),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "journal io: {e}"),
            Self::Rollback { journal, anchor } => {
                write!(
                    f,
                    "rollback detected: journal generation {journal} < anchor {anchor}"
                )
            }
            Self::Corrupt(w) => write!(f, "journal corrupt: {w}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredRecord {
    owner: HybridVerifyingKey,
    version: u32,
    key_share: [u8; 32],
    tag: [u8; 32],
    #[serde(with = "serde_bytes")]
    share_ct: Vec<u8>,
    attempts: u8,
    failures: Vec<u64>,
}

impl StoredRecord {
    fn of(r: &GuardRecord) -> StoredRecord {
        StoredRecord {
            owner: r.owner.clone(),
            version: r.version,
            key_share: *r.key_share,
            tag: r.tag,
            share_ct: r.share_ct.clone(),
            attempts: r.attempts,
            failures: r.failures.clone(),
        }
    }

    fn into_record(self) -> GuardRecord {
        GuardRecord {
            owner: self.owner,
            version: self.version,
            key_share: Zeroizing::new(self.key_share),
            tag: self.tag,
            share_ct: self.share_ct.clone(),
            attempts: self.attempts,
            failures: self.failures.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
enum Op {
    Put(GuardId, StoredRecord),
    Erase(GuardId),
    Snapshot(Vec<(GuardId, StoredRecord)>),
}

#[derive(Serialize, Deserialize)]
struct Entry {
    generation: u64,
    op: Op,
}

pub struct DurableStore {
    dir: PathBuf,
    key: LessSafeKey,
    anchor: Box<dyn Anchor>,
    records: HashMap<GuardId, GuardRecord>,
    file: File,
    generation: u64,
    entries_since_snapshot: u64,
    poisoned: bool,
}

fn cipher(key: &[u8; 32]) -> Result<LessSafeKey, StoreError> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| StoreError::Corrupt("state key"))
}

fn seal_entry(key: &LessSafeKey, entry: &Entry) -> Result<Vec<u8>, StoreError> {
    let plain = Zeroizing::new(
        postcard::to_allocvec(entry).map_err(|_| StoreError::Corrupt("encode entry"))?,
    );
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..8].copy_from_slice(&entry.generation.to_be_bytes());
    onepass_core::crypto::fill_random(&mut nonce[8..])
        .map_err(|_| StoreError::Corrupt("random"))?;
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(AAD),
        &mut buf,
    )
    .map_err(|_| StoreError::Corrupt("seal entry"))?;
    let mut out = Vec::with_capacity(4 + NONCE_LEN + buf.len());
    out.extend_from_slice(&((NONCE_LEN + buf.len()) as u32).to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    Ok(out)
}

fn open_entry(key: &LessSafeKey, body: &[u8]) -> Result<Entry, StoreError> {
    if body.len() < NONCE_LEN + 16 {
        return Err(StoreError::Corrupt("short entry"));
    }
    let (n, ct) = body.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(n).map_err(|_| StoreError::Corrupt("nonce"))?;
    let mut buf = Zeroizing::new(ct.to_vec());
    let plain = key
        .open_in_place(nonce, Aad::from(AAD), &mut buf)
        .map_err(|_| StoreError::Corrupt("entry does not open"))?;
    let entry: Entry =
        postcard::from_bytes(plain).map_err(|_| StoreError::Corrupt("entry decode"))?;
    // The nonce embeds the generation: they must agree.
    if n[..8] != entry.generation.to_be_bytes() {
        return Err(StoreError::Corrupt("nonce generation"));
    }
    Ok(entry)
}

impl DurableStore {
    /// Open (or create) the store in `dir`. Refuses a journal behind the
    /// anchor ([`StoreError::Rollback`]) and any tampered entry.
    pub fn open(
        dir: &Path,
        state_key: &[u8; 32],
        mut anchor: Box<dyn Anchor>,
    ) -> Result<DurableStore, StoreError> {
        fs::create_dir_all(dir)?;
        let key = cipher(state_key)?;
        let path = dir.join("journal.bin");
        let mut raw = Vec::new();
        match File::open(&path) {
            Ok(mut f) => {
                f.read_to_end(&mut raw)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut records: HashMap<GuardId, GuardRecord> = HashMap::new();
        let mut generation = 0u64;
        let mut entries = 0u64;
        let mut good_len = 0usize;
        if raw.is_empty() {
            // A new journal.
        } else {
            if raw.len() < MAGIC.len() || &raw[..MAGIC.len()] != MAGIC {
                return Err(StoreError::Corrupt("magic"));
            }
            good_len = MAGIC.len();
            let mut first = true;
            let mut at = MAGIC.len();
            while at < raw.len() {
                // A torn final entry (crash mid-write) is dropped; its
                // generation was never answered.
                if raw.len() - at < 4 {
                    break;
                }
                let len = u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
                if len > MAX_ENTRY {
                    return Err(StoreError::Corrupt("entry length"));
                }
                if raw.len() - at - 4 < len {
                    break;
                }
                let entry = open_entry(&key, &raw[at + 4..at + 4 + len])?;
                let is_snapshot = matches!(entry.op, Op::Snapshot(_));
                if first {
                    // The first entry may start at any generation (after a
                    // compaction it is a snapshot).
                    first = false;
                } else if entry.generation != generation + 1 {
                    return Err(StoreError::Corrupt("generation gap"));
                }
                generation = entry.generation;
                match entry.op {
                    Op::Put(id, r) => {
                        records.insert(id, r.into_record());
                    }
                    Op::Erase(id) => {
                        records.remove(&id);
                    }
                    Op::Snapshot(all) => {
                        records.clear();
                        for (id, r) in all {
                            records.insert(id, r.into_record());
                        }
                    }
                }
                entries = if is_snapshot { 0 } else { entries + 1 };
                at += 4 + len;
                good_len = at;
            }
        }
        let anchored = anchor.read()?;
        if generation < anchored {
            return Err(StoreError::Rollback {
                journal: generation,
                anchor: anchored,
            });
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)?;
        if raw.is_empty() {
            file.write_all(MAGIC)?;
            file.sync_all()?;
        } else if good_len < raw.len() {
            file.set_len(good_len as u64)?;
            file.sync_all()?;
        }
        if generation > anchored {
            anchor.advance(generation)?;
        }
        let mut s = DurableStore {
            dir: dir.to_path_buf(),
            key,
            anchor,
            records,
            file,
            generation,
            entries_since_snapshot: entries,
            poisoned: false,
        };
        if s.entries_since_snapshot >= COMPACT_AFTER {
            s.compact()?;
        }
        Ok(s)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// False once a write or anchor update failed: the server must stop
    /// answering and be restarted (it then replays the journal).
    pub fn healthy(&self) -> bool {
        !self.poisoned
    }

    fn commit(&mut self, op: Op) -> Result<(), StoreError> {
        let generation = self.generation + 1;
        let bytes = seal_entry(&self.key, &Entry { generation, op })?;
        self.file.write_all(&bytes)?;
        self.file.sync_data()?;
        self.anchor.advance(generation)?;
        self.generation = generation;
        self.entries_since_snapshot += 1;
        Ok(())
    }

    /// Rewrite the journal as one snapshot now (also runs on its own after
    /// many entries). Poisons the store on failure.
    pub fn compact_now(&mut self) -> Result<(), StoreError> {
        self.compact().inspect_err(|_| self.poisoned = true)
    }

    /// Rewrite the journal as one snapshot entry (tmp + rename).
    fn compact(&mut self) -> Result<(), StoreError> {
        let generation = self.generation + 1;
        let all = self
            .records
            .iter()
            .map(|(id, r)| (*id, StoredRecord::of(r)))
            .collect();
        let bytes = seal_entry(
            &self.key,
            &Entry {
                generation,
                op: Op::Snapshot(all),
            },
        )?;
        let path = self.dir.join("journal.bin");
        let tmp = self.dir.join("journal.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(MAGIC)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, &path)?;
        fs::File::open(&self.dir)?.sync_all()?;
        self.file = OpenOptions::new().append(true).read(true).open(&path)?;
        self.anchor.advance(generation)?;
        self.generation = generation;
        self.entries_since_snapshot = 0;
        Ok(())
    }

    fn apply(&mut self, op: Op) {
        if self.poisoned {
            return;
        }
        let r = self.commit(op);
        if let Err(e) = r {
            self.poisoned = true;
            crate::logging::error("store_poisoned", &[("reason", e.to_string().into())]);
        } else if self.entries_since_snapshot >= COMPACT_AFTER
            && let Err(e) = self.compact()
        {
            self.poisoned = true;
            crate::logging::error("store_poisoned", &[("reason", e.to_string().into())]);
        }
    }
}

impl RealmStore for DurableStore {
    fn get(&self, id: &GuardId) -> Option<GuardRecord> {
        self.records.get(id).cloned()
    }

    fn put(&mut self, id: GuardId, record: GuardRecord) {
        let stored = StoredRecord::of(&record);
        self.apply(Op::Put(id, stored));
        // Memory follows the journal only once it is durable; a poisoned
        // store is never read again by the server.
        if !self.poisoned {
            self.records.insert(id, record);
        }
    }

    fn erase(&mut self, id: &GuardId) {
        self.apply(Op::Erase(*id));
        if !self.poisoned {
            self.records.remove(id);
        }
    }
}
