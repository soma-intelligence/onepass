//! The rollback anchor (spec R1): a monotonic generation kept outside the
//! journal's disk. After every state change the realm advances the anchor;
//! at start it refuses a journal whose generation is behind the anchor.
//!
//! What this buys depends on where the anchor lives. A file on the same
//! disk protects nothing against a snapshot restore (use it for tests and
//! the local realm). A strongly consistent cloud record (conditional write
//! on Azure Table, DynamoDB or Firestore) written only by the realm's
//! workload identity detects a restored disk. The realms stay marked
//! `rollback-exposed` in the pinned list until each runs a consensus group
//! (SVR3 style) or a hardware counter.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub trait Anchor: Send {
    /// The highest generation ever acknowledged.
    fn read(&self) -> io::Result<u64>;
    /// Raise the anchor to `generation`. Must be durable before it returns
    /// and must never lower the value.
    fn advance(&mut self, generation: u64) -> io::Result<()>;
}

/// An anchor in a file (tmp + rename + fsync). Not rollback resistant on
/// its own disk.
pub struct FileAnchor {
    path: PathBuf,
}

impl FileAnchor {
    pub fn new(path: impl Into<PathBuf>) -> FileAnchor {
        FileAnchor { path: path.into() }
    }
}

impl Anchor for FileAnchor {
    fn read(&self) -> io::Result<u64> {
        match fs::read(&self.path) {
            Ok(b) => {
                let a: [u8; 8] = b
                    .as_slice()
                    .try_into()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "anchor length"))?;
                Ok(u64::from_be_bytes(a))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    fn advance(&mut self, generation: u64) -> io::Result<()> {
        if self.read()? > generation {
            return Err(io::Error::other("anchor would go backwards"));
        }
        let tmp = self.path.with_extension("tmp");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&generation.to_be_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}

/// An in-memory anchor that outlives the store, so tests can restart a
/// realm (and roll its disk back) against the same anchor.
#[derive(Clone, Default)]
pub struct MemoryAnchor(Arc<AtomicU64>);

impl MemoryAnchor {
    pub fn value(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl Anchor for MemoryAnchor {
    fn read(&self) -> io::Result<u64> {
        Ok(self.value())
    }

    fn advance(&mut self, generation: u64) -> io::Result<()> {
        let prev = self.0.fetch_max(generation, Ordering::SeqCst);
        if prev > generation {
            return Err(io::Error::other("anchor would go backwards"));
        }
        Ok(())
    }
}
