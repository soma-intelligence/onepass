//! The locked screen of the Mac (spec
//! `docs/superpowers/specs/2026-12-21-account-environment-and-polish-design.md`
//! 2 and 4): the vault may stay open behind it for a few minutes, and no
//! client gets a secret meanwhile.
//!
//! One switch per process, set by the app. Every server reads it where it
//! reaches the vault or grants an approval: the bridge (extension and fill
//! helper), the MCP server and the SSH agent. They answer as on a locked
//! vault. The app's own screens go through `Session` and are not concerned.
//!
//! One session is served behind a locked screen: an agents-only window
//! (`RemoteUnlocker`) the owner opened from the iPhone after the screen
//! locked, as on a locked vault. A window opened before that is refused.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::session::Session;

/// How often the switch changed: odd while the screen is locked.
struct Switch(AtomicU64);

impl Switch {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn set(&self, locked: bool) {
        // An update that changes nothing is not an error.
        let _ = self.0.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            ((n % 2 == 1) != locked).then_some(n + 1)
        });
    }

    fn locked(&self) -> bool {
        self.0.load(Ordering::SeqCst) % 2 == 1
    }

    /// How many times the screen locked so far, a lock in progress
    /// included.
    fn locks(&self) -> u64 {
        self.0.load(Ordering::SeqCst).div_ceil(2)
    }

    /// Whether agents may use a session opened when `opened` locks were
    /// counted.
    fn serves(&self, agent_only: bool, opened: u64) -> bool {
        !self.locked() || (agent_only && opened == self.locks())
    }
}

static SWITCH: Switch = Switch::new();

/// The app says that the screen locked (true), or that its owner is back
/// (false). While it is on, every request of the extension, of the fill
/// helper, of the MCP clients and of the SSH clients that would read or
/// use the vault gets the answer of a locked vault, and no approval is
/// granted, not even one asked before the lock. Set it before anything
/// else on a lock, and after everything else on the return. Repeating a
/// value changes nothing.
#[uniffi::export]
pub fn set_screen_locked(locked: bool) {
    SWITCH.set(locked);
}

/// The value given to `set_screen_locked` last, false at the start.
#[uniffi::export]
pub fn is_screen_locked() -> bool {
    SWITCH.locked()
}

/// The count of screen locks a new session or a question remembers.
pub(crate) fn locks() -> u64 {
    SWITCH.locks()
}

/// Whether the agents may use `session` now.
pub(crate) fn serves_agents(session: &Session) -> bool {
    SWITCH.serves(session.is_agent_only(), session.screen_locks())
}

/// A question put to the user: its answer counts only if the screen did
/// not lock meanwhile.
pub(crate) struct Asked(u64);

impl Asked {
    /// `None` when `session` serves nobody now: nothing is asked.
    pub(crate) fn of(session: &Session) -> Option<Self> {
        serves_agents(session).then(|| Self(locks()))
    }

    pub(crate) fn still_holds(&self, session: &Session) -> bool {
        self.0 == locks() && serves_agents(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_counts_locks_not_repeats() {
        let s = Switch::new();
        assert!(!s.locked());
        assert_eq!(s.locks(), 0);
        s.set(false);
        assert_eq!(s.locks(), 0);
        s.set(true);
        s.set(true);
        assert!(s.locked());
        assert_eq!(s.locks(), 1);
        s.set(false);
        assert!(!s.locked());
        // Back: a question asked behind the lock is not older than it.
        assert_eq!(s.locks(), 1);
        s.set(true);
        assert_eq!(s.locks(), 2);
    }

    #[test]
    fn only_a_window_the_phone_opened_behind_the_lock_is_served() {
        let s = Switch::new();
        let before = s.locks();
        assert!(s.serves(false, before) && s.serves(true, before));
        s.set(true);
        let behind = s.locks();
        // Full sessions, whenever they opened, and the windows from before.
        assert!(!s.serves(false, before) && !s.serves(false, behind));
        assert!(!s.serves(true, before));
        assert!(s.serves(true, behind));
        // The next lock ends that window too.
        s.set(false);
        assert!(s.serves(true, behind));
        s.set(true);
        assert!(!s.serves(true, behind));
    }
}
