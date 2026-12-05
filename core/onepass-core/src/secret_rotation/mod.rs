//! Rotation of API keys and other third-party secrets (spec
//! `2026-11-29-key-rotation-design.md`, board OP-26). Not the account key
//! rotation of `repo::rotate`.
//!
//! The engine issues a new secret at the provider, verifies it, saves the
//! item, then revokes the old secret (now, or after a grace period). It
//! performs no I/O: requests go through the caller's [`Http`]. Nothing here
//! prints or returns a secret value: errors carry a code and an HTTP status.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod engine;
pub mod http;
pub mod policy;
pub mod providers;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

use std::fmt;

pub use engine::{
    DueItems, OldKey, Reminder, ReminderKind, RevokeSummary, RotationReport, RotationState,
    due_items, reminders, revoke_due, rotate, state,
};
pub use http::{Http, HttpError, HttpRequest, HttpResponse, Method};
pub use policy::{
    Policy, Previous, ProviderKind, Revocation, Status, confirm_manual_revoke, history,
    is_rotation_section,
};

/// Step of a rotation, for error reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Auth,
    Issue,
    Verify,
    Revoke,
    Rollback,
}

impl Step {
    pub fn id(self) -> &'static str {
        match self {
            Step::Auth => "auth",
            Step::Issue => "issue",
            Step::Verify => "verify",
            Step::Revoke => "revoke",
            Step::Rollback => "rollback",
        }
    }
}

/// Why a rotation did not happen. Never holds a secret or a response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationError {
    /// The item has no rotation policy.
    NoPolicy,
    /// A parameter the provider needs is missing or malformed.
    Param(&'static str),
    /// The admin item lacks a field the provider needs.
    AdminField(&'static str),
    /// The admin item named by the policy is not in the vault.
    AdminMissing,
    /// An assisted provider needs the new value from the user.
    NeedsValue,
    /// An automatic provider was handed a value it would ignore.
    ValueNotExpected,
    /// The rotated field is empty or not text.
    NoCurrentValue,
    Transport(Step, HttpError),
    /// The provider answered with an unexpected status.
    Provider(Step, u16),
    /// The provider answered 2xx with a body the engine cannot read.
    Malformed(Step),
    /// The new secret did not authenticate: it was revoked again.
    VerifyFailed,
    /// Verification failed and the revocation of the new secret failed
    /// too: a key may remain at the provider.
    RollbackFailed,
    /// Saving the item failed; the new secret was revoked again.
    SaveFailed,
}

impl RotationError {
    /// Stable code, stored in `rotation_status` and shown by the apps.
    pub fn code(&self) -> String {
        match self {
            RotationError::NoPolicy => "no_policy".into(),
            RotationError::Param(p) => format!("param_{p}"),
            RotationError::AdminField(f) => format!("admin_{f}"),
            RotationError::AdminMissing => "admin_missing".into(),
            RotationError::NeedsValue => "needs_value".into(),
            RotationError::ValueNotExpected => "value_not_expected".into(),
            RotationError::NoCurrentValue => "no_current_value".into(),
            RotationError::Transport(s, _) => format!("{}_unreachable", s.id()),
            RotationError::Provider(s, status) => format!("{}_http_{status}", s.id()),
            RotationError::Malformed(s) => format!("{}_malformed", s.id()),
            RotationError::VerifyFailed => "verify_failed".into(),
            RotationError::RollbackFailed => "rollback_failed".into(),
            RotationError::SaveFailed => "save_failed".into(),
        }
    }
}

impl fmt::Display for RotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RotationError::NoPolicy => f.write_str("no rotation policy on this item"),
            RotationError::Param(p) => write!(f, "rotation parameter missing or invalid: {p}"),
            RotationError::AdminField(x) => write!(f, "admin item lacks the field {x}"),
            RotationError::AdminMissing => f.write_str("admin item not found"),
            RotationError::NeedsValue => {
                f.write_str("this provider needs the new value (create it at the provider first)")
            }
            RotationError::ValueNotExpected => {
                f.write_str("this provider creates the new value itself")
            }
            RotationError::NoCurrentValue => f.write_str("the rotated field is empty"),
            RotationError::Transport(s, e) => write!(f, "{} step: {e}", s.id()),
            RotationError::Provider(s, status) => {
                write!(f, "{} step: provider answered HTTP {status}", s.id())
            }
            RotationError::Malformed(s) => write!(f, "{} step: unreadable provider answer", s.id()),
            RotationError::VerifyFailed => {
                f.write_str("the new secret did not authenticate; it was revoked, nothing changed")
            }
            RotationError::RollbackFailed => f.write_str(
                "the new secret did not authenticate and could not be revoked: check the provider",
            ),
            RotationError::SaveFailed => {
                f.write_str("the item could not be saved; the new secret was revoked")
            }
        }
    }
}

impl std::error::Error for RotationError {}
