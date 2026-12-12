//! The pinned organisation on disk: `pin.bin` in the app's state folder for
//! that org, `OrgPin::encode` (no serde), `invites.bin`, the invitations
//! this device issued, and `access.bin`, the member credentials this
//! device bound on acceptance (R38). Each file is written whole to a
//! temporary file in the same folder, then renamed over the old one: a
//! crash or a refused update leaves the previous file byte for byte. The
//! folder is private (0700 on Unix).

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use onepass_core::org::OrgPin;

use crate::error::{OnePassError, invalid};

const PIN_FILE: &str = "pin.bin";
const INVITES_FILE: &str = "invites.bin";
const INVITES_VERSION: u8 = 1;
const ACCESS_FILE: &str = "access.bin";
const ACCESS_VERSION: u8 = 1;

static PIN_LOCK: Mutex<()> = Mutex::new(());

/// Held around every read-compare-write of a pin in this process, so two
/// clients on the same folder never write an older pin over a newer one.
/// (Another process is not covered: one app process owns its state folder.)
pub(crate) fn pin_lock() -> MutexGuard<'static, ()> {
    PIN_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The pin in `dir`, `None` when there is none yet. A pin that does not
/// decode is refused (`InvalidInput`), never replaced silently.
pub(crate) fn load_pin(dir: &Path) -> Result<Option<OrgPin>, OnePassError> {
    match fs::read(dir.join(PIN_FILE)) {
        Ok(bytes) => Ok(Some(OrgPin::decode(&bytes)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(OnePassError::Store),
    }
}

/// Replace the pin in `dir` (created 0700 if missing) atomically.
pub(crate) fn save_pin(dir: &Path, pin: &OrgPin) -> Result<(), OnePassError> {
    write_atomic(dir, PIN_FILE, &pin.encode()).map_err(|_| OnePassError::Store)
}

/// An invitation this device issued, for `issued_here` and its label. The
/// invite credential seed and the member token are never written (they
/// live in the link only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalInvite {
    pub(crate) account_id: [u8; 16],
    pub(crate) nonce: [u8; 32],
    /// The link credential's id (public), revoked on decline or accept.
    pub(crate) credential_id: [u8; 16],
    pub(crate) label: String,
    pub(crate) created_at: i64,
}

/// `invites.bin`: `[INVITES_VERSION] || postcard(Vec<(account_id, nonce,
/// credential_id, label, created_at)>)`.
type InviteRow = ([u8; 16], [u8; 32], [u8; 16], String, i64);

/// The invitations in `dir`, empty when there is no file. A file that does
/// not decode is refused (`InvalidInput`), never replaced silently.
pub(crate) fn load_invites(dir: &Path) -> Result<Vec<LocalInvite>, OnePassError> {
    let bytes = match fs::read(dir.join(INVITES_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(OnePassError::Store),
    };
    let bad = || invalid("invites file");
    let rest = match bytes.split_first() {
        Some((&INVITES_VERSION, rest)) => rest,
        _ => return Err(bad()),
    };
    let (rows, tail) = postcard::take_from_bytes::<Vec<InviteRow>>(rest).map_err(|_| bad())?;
    if !tail.is_empty() {
        return Err(bad());
    }
    Ok(rows
        .into_iter()
        .map(
            |(account_id, nonce, credential_id, label, created_at)| LocalInvite {
                account_id,
                nonce,
                credential_id,
                label,
                created_at,
            },
        )
        .collect())
}

/// Adds `invite` to `invites.bin` in `dir` (atomic, under the pin lock).
pub(crate) fn add_invite(dir: &Path, invite: LocalInvite) -> Result<(), OnePassError> {
    let _lock = pin_lock();
    let mut all = load_invites(dir)?;
    all.push(invite);
    let rows: Vec<InviteRow> = all
        .into_iter()
        .map(|i| {
            (
                i.account_id,
                i.nonce,
                i.credential_id,
                i.label,
                i.created_at,
            )
        })
        .collect();
    let mut bytes = vec![INVITES_VERSION];
    bytes.extend(postcard::to_allocvec(&rows).map_err(|_| OnePassError::Store)?);
    write_atomic(dir, INVITES_FILE, &bytes).map_err(|_| OnePassError::Store)
}

/// Where a member's own org mailbox credential stands for this device (R38
/// (c), (d)), as bound when this device accepted the member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    /// The grant has not been confirmed yet (it failed, or its answer was
    /// lost): the next update grants, never changes a role.
    Pending,
    /// Granted by the server: later updates change its role or revoke it.
    Granted,
    /// The server already knew the key when this device granted it: it is
    /// not this member's to move, and this device never touches it.
    Refused,
}

/// A member credential this device bound when it accepted the member: the
/// public key from its verified join request at that time, and where the
/// grant stands. Later edits use it, never a request read again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalAccess {
    pub(crate) account_id: [u8; 16],
    pub(crate) key: [u8; 32],
    pub(crate) bound: Bound,
}

/// `access.bin`: `[ACCESS_VERSION] || postcard(Vec<(account_id, key,
/// bound)>)`, bound 0 pending, 1 granted, 2 refused.
type AccessRow = ([u8; 16], [u8; 32], u8);

/// The bound credentials in `dir`, empty when there is no file. A file that
/// does not decode is refused (`InvalidInput`), never replaced silently.
pub(crate) fn load_access(dir: &Path) -> Result<Vec<LocalAccess>, OnePassError> {
    let bytes = match fs::read(dir.join(ACCESS_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(OnePassError::Store),
    };
    let bad = || invalid("access file");
    let rest = match bytes.split_first() {
        Some((&ACCESS_VERSION, rest)) => rest,
        _ => return Err(bad()),
    };
    let (rows, tail) = postcard::take_from_bytes::<Vec<AccessRow>>(rest).map_err(|_| bad())?;
    if !tail.is_empty() {
        return Err(bad());
    }
    rows.into_iter()
        .map(|(account_id, key, bound)| {
            let bound = match bound {
                0 => Bound::Pending,
                1 => Bound::Granted,
                2 => Bound::Refused,
                _ => return Err(bad()),
            };
            Ok(LocalAccess {
                account_id,
                key,
                bound,
            })
        })
        .collect()
}

/// Puts `access` in `access.bin` in `dir`, in place of the account's
/// previous row (atomic, under the pin lock).
pub(crate) fn save_access(dir: &Path, access: LocalAccess) -> Result<(), OnePassError> {
    let _lock = pin_lock();
    let mut all = load_access(dir)?;
    all.retain(|a| a.account_id != access.account_id);
    all.push(access);
    let rows: Vec<AccessRow> = all
        .into_iter()
        .map(|a| {
            let bound = match a.bound {
                Bound::Pending => 0,
                Bound::Granted => 1,
                Bound::Refused => 2,
            };
            (a.account_id, a.key, bound)
        })
        .collect();
    let mut bytes = vec![ACCESS_VERSION];
    bytes.extend(postcard::to_allocvec(&rows).map_err(|_| OnePassError::Store)?);
    write_atomic(dir, ACCESS_FILE, &bytes).map_err(|_| OnePassError::Store)
}

/// `bytes` as `dir/name`, atomically (the SSO configuration file).
pub(crate) fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), OnePassError> {
    write_atomic(dir, name, bytes).map_err(|_| OnePassError::Store)
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    create_private_dir(dir)?;
    // A name of its own per write: two writers never share a temporary file.
    let suffix =
        onepass_core::crypto::random_array::<8>().map_err(|_| std::io::Error::other("random"))?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!("{name}.{}.{suffix}.tmp", std::process::id()));
    let written = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, dir.join(name))
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // The rename itself reaches the disk with the folder.
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // An existing folder (made by the app) is narrowed too.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}
