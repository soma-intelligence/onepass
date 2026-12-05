//! The error type crossing the FFI. Never carries a field value.

use std::fmt;

use onepass_core::guarded_kit::GuardError;
use onepass_core::{Error, IntegrityError};
use onepass_mailbox::OrgStoreError;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum OnePassError {
    WrongPassword,
    NotFound,
    Conflict,
    Locked,
    Validation {
        field: String,
        reason: String,
    },
    Integrity {
        kind: String,
    },
    InvalidInput {
        what: String,
    },
    Store,
    Crypto,
    PasskeyExcluded,
    /// Key rotation v2 (spec 8.1, R10): a rotation waits for the user's
    /// answer ("C'est moi" or "Ce n'était pas moi"): the device reads, it
    /// writes nothing. The app shows the confirmation screen
    /// (`pending_rotation`) and the banner "Lecture seule jusqu'à ta
    /// réponse".
    ReadOnly,
    /// An Emergency Kit made before a rotation (spec 7.5 step 4, R14): the
    /// keys changed on `rotator` (this device's local name for it, or "un
    /// autre appareil", never a name read from the server) at `at` (Unix
    /// seconds). Nothing was restored.
    OutdatedKit {
        rotator: String,
        at: i64,
    },
    /// The operation needs this device `Current` and a rotation is under
    /// way: a rotation waits for the user's answer (answer it first), this
    /// device still pushes its own rotation, or replays its own writes
    /// under the new keys (sync first, then retry).
    RotationPending,
    /// A valid lineage record revokes this device (spec 8.4): locked, it is
    /// erased 7 days after it first read it unless the user answers "Ce
    /// n'était pas moi" (`quarantine_tick`, `quarantine_resolve`).
    Quarantined,
    /// A valid lineage record does not list this device (spec 8.1): it
    /// reads, it writes nothing; its exits are "Ce n'était pas moi", a
    /// re-pair or the Emergency Kit.
    Orphaned,
    /// This session is open on an identity the device left (it followed a
    /// rotation in another session or process): lock and unlock again,
    /// never retry the call (Task 8).
    IdentityLeft,
    /// The remote unlock envelope `C` no longer opens the account (master
    /// password changed elsewhere): erase it and enroll again.
    RemoteUnlockStale,
    /// The mailbox refused the request as stale: this device's clock is
    /// more than 300 s off. The app asks the user to fix the time.
    ClockSkew,
    /// The mailbox could not be used: unreachable, busy, refused, or an
    /// answer the protocol does not allow. `reason` is the client's, never
    /// a field value.
    MailboxUnavailable {
        reason: String,
    },
    /// The mailbox refused the call to this credential: its role does not
    /// allow it (a grant or a locator by a non-manager, an abandon of a
    /// mailbox no longer fresh).
    Forbidden,
    /// Sharing: this account reads this shared vault only (role `Read`).
    ReadOnlyRole,
    /// Sharing: the contact must be verified in person (or by a compared
    /// safety number) for this: a role above Read, or a writer's new
    /// identity.
    ContactNotVerified,
    /// Sharing: the server showed two different member lists (alert).
    MembershipFork,
    /// Sharing: this account's new identity waits for a manager's
    /// confirmation; the vault reads but does not write yet.
    IdentityPending,
    /// Organization: the organization does not match the fingerprint this
    /// device pinned.
    OrgPinMismatch,
    /// The Mac fill helper: the app is not running, its bridge is off, or
    /// the connection to it was lost. The helper offers "Open OnePass".
    AppClosed,
    /// Guarded Kit: the account is guarded and this call got no guard. On a
    /// device that kept none, unlock through the realms
    /// (`GuardRestore`).
    GuardRequired,
    /// Guarded Kit: wrong password at the realms. `remaining` attempts are
    /// left at the realm with the fewest (the restore screen shows it from
    /// the first failure, spec 9).
    GuardWrongPassword {
        remaining: u8,
    },
    /// Guarded Kit: only `reached` of the `needed` realms answered. Retry
    /// later; nothing was spent at the realms that did not answer.
    GuardUnavailable {
        reached: u8,
        needed: u8,
    },
    /// Guarded Kit: a realm refused or misbehaved (unsigned or unexpected
    /// answer, a share or the locator that does not open).
    GuardRealm,
}

impl fmt::Display for OnePassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("wrong password or secret key"),
            Self::NotFound => f.write_str("not found"),
            Self::Conflict => f.write_str("concurrent write, retry"),
            Self::Locked => f.write_str("locked"),
            Self::Validation { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::Integrity { kind } => write!(f, "integrity check failed: {kind}"),
            Self::InvalidInput { what } => write!(f, "invalid input: {what}"),
            Self::Store => f.write_str("store error"),
            Self::Crypto => f.write_str("cryptographic operation failed"),
            Self::PasskeyExcluded => {
                f.write_str("a passkey the relying party excluded already exists")
            }
            Self::ReadOnly => f.write_str("read only until the key rotation is answered"),
            Self::OutdatedKit { .. } => {
                f.write_str("emergency kit outdated: the keys changed since")
            }
            Self::RotationPending => f.write_str("a key rotation is under way"),
            Self::Quarantined => f.write_str("this device was removed from the account"),
            Self::Orphaned => f.write_str("this device is not in the account's keys"),
            Self::IdentityLeft => f.write_str("the account keys changed: lock and unlock"),
            Self::RemoteUnlockStale => f.write_str("remote unlock must be enrolled again"),
            Self::ClockSkew => f.write_str("device clock is too far off"),
            Self::MailboxUnavailable { reason } => write!(f, "mailbox unavailable: {reason}"),
            Self::Forbidden => f.write_str("not allowed for this credential"),
            Self::ReadOnlyRole => f.write_str("read only in this shared vault"),
            Self::ContactNotVerified => f.write_str("the contact must be verified in person"),
            Self::MembershipFork => f.write_str("the server showed two member lists"),
            Self::IdentityPending => f.write_str("new identity waiting for a manager"),
            Self::OrgPinMismatch => {
                f.write_str("the organisation does not match its pinned fingerprint")
            }
            Self::AppClosed => f.write_str("the OnePass app is not reachable"),
            Self::GuardRequired => f.write_str("the account needs its guard"),
            Self::GuardWrongPassword { remaining } => {
                write!(f, "wrong password, {remaining} attempts left")
            }
            Self::GuardUnavailable { reached, needed } => {
                write!(f, "only {reached} of {needed} realms answered")
            }
            Self::GuardRealm => f.write_str("a realm refused the guard"),
        }
    }
}

impl std::error::Error for OnePassError {}

pub(crate) fn integrity_kind(e: IntegrityError) -> &'static str {
    match e {
        IntegrityError::Commitment => "commitment",
        IntegrityError::Aead => "aead",
        IntegrityError::Signature => "signature",
        IntegrityError::ManifestRollback => "manifest_rollback",
        IntegrityError::ManifestMissingItem => "manifest_missing_item",
        IntegrityError::ManifestUnexpectedItem => "manifest_unexpected_item",
        IntegrityError::ManifestItemMismatch => "manifest_item_mismatch",
        IntegrityError::ParamsUnsigned => "params_unsigned",
        IntegrityError::ParamsDowngrade => "params_downgrade",
        IntegrityError::WrongKind => "wrong_kind",
        IntegrityError::WrongContext => "wrong_context",
        IntegrityError::VaultMissing => "vault_missing",
        IntegrityError::EpochRollback => "epoch_rollback",
        IntegrityError::ParamsRollback => "params_rollback",
        IntegrityError::DeviceListRollback => "device_list_rollback",
        IntegrityError::VaultListRollback => "vault_list_rollback",
        IntegrityError::RemoteSignature => "remote_signature",
        IntegrityError::RemoteExpired => "remote_expired",
        IntegrityError::RemoteReplay => "remote_replay",
        IntegrityError::RemoteUnknownDevice => "remote_unknown_device",
        IntegrityError::RemoteWrongRecipient => "remote_wrong_recipient",
        IntegrityError::RemoteUnknownRequest => "remote_unknown_request",
        IntegrityError::ContactBookRollback => "contact_book_rollback",
        IntegrityError::MembershipRollback => "membership_rollback",
        IntegrityError::MembershipFork => "membership_fork",
        IntegrityError::FamilyRollback => "family_rollback",
        IntegrityError::SyncHomeRollback => "sync_home_rollback",
        IntegrityError::OrgLineageRollback => "org_lineage_rollback",
        IntegrityError::OrgLineageFork => "org_lineage_fork",
        IntegrityError::OrgQuorum => "org_quorum",
        IntegrityError::OrgRosterRollback => "org_roster_rollback",
        IntegrityError::OrgRosterFork => "org_roster_fork",
        IntegrityError::OrgRoleDenied => "org_role_denied",
        IntegrityError::OrgPinMismatch => "org_pin_mismatch",
        IntegrityError::OrgSsoToken => "org_sso_token",
        IntegrityError::OrgSsoRollback => "org_sso_rollback",
        IntegrityError::OrgSsoRequired => "org_sso_required",
    }
}

impl From<Error> for OnePassError {
    fn from(e: Error) -> Self {
        match e {
            Error::Crypto => Self::Crypto,
            Error::WrongPassword => Self::WrongPassword,
            Error::Integrity(IntegrityError::MembershipFork) => Self::MembershipFork,
            Error::Integrity(IntegrityError::OrgPinMismatch) => Self::OrgPinMismatch,
            Error::Integrity(i) => Self::Integrity {
                kind: integrity_kind(i).to_owned(),
            },
            Error::InvalidFormat(what) => Self::InvalidInput {
                what: what.to_owned(),
            },
            Error::NotFound => Self::NotFound,
            Error::Conflict => Self::Conflict,
            Error::Store(_) => Self::Store,
            // Refined by the session to `Orphaned` or `Quarantined` when
            // a lock makes it read-only (`Session::with`).
            Error::ReadOnly => Self::ReadOnly,
            Error::OutdatedKit { rotator, at } => Self::OutdatedKit { rotator, at },
            Error::Guard(g) => match g {
                GuardError::Required => Self::GuardRequired,
                GuardError::WrongPassword { remaining } => Self::GuardWrongPassword { remaining },
                GuardError::Unavailable { reached, needed } => {
                    Self::GuardUnavailable { reached, needed }
                }
                GuardError::Crypto => Self::Crypto,
                GuardError::Config(what) => Self::InvalidInput {
                    what: what.to_owned(),
                },
                GuardError::Malformed(_)
                | GuardError::RealmSignature
                | GuardError::Unexpected
                | GuardError::ShareRefused
                | GuardError::LocatorRefused => Self::GuardRealm,
                GuardError::Transport(_) => Self::GuardUnavailable {
                    reached: 0,
                    needed: onepass_core::guarded_kit::DEFAULT_THRESHOLD,
                },
            },
            // The core's refusal of a quarantined device (spec 8.4).
            Error::Validation(v) if v.field == "device" && v.reason == "quarantined" => {
                Self::Quarantined
            }
            // Sharing (plan 4 Task 3): the refusals the screens act on.
            Error::Validation(v) if v.field == "role" && v.reason == "read only" => {
                Self::ReadOnlyRole
            }
            Error::Validation(v)
                if (v.field == "contact" && v.reason == "not verified")
                    || (v.field == "proof" && v.reason == "in person required") =>
            {
                Self::ContactNotVerified
            }
            Error::Validation(v) if v.field == "vault" && v.reason == "identity pending" => {
                Self::IdentityPending
            }
            Error::Validation(v) => Self::Validation {
                field: v.field,
                reason: v.reason.to_owned(),
            },
        }
    }
}

/// A foreign `FfiPqDeviceHalf` that panicked or threw something other than
/// a `OnePassError`: a failed cryptographic operation, nothing written.
impl From<uniffi::UnexpectedUniFFICallbackError> for OnePassError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Crypto
    }
}

/// An org store failure: a write-once record already holding other bytes,
/// or a rewrite that lost its race, is a conflict; a mailbox failure is the
/// mailbox's.
impl From<OrgStoreError> for OnePassError {
    fn from(e: OrgStoreError) -> Self {
        match e {
            OrgStoreError::Taken | OrgStoreError::Contended => Self::Conflict,
            OrgStoreError::Mailbox(e) => e.into(),
        }
    }
}

pub(crate) fn invalid(what: &str) -> OnePassError {
    OnePassError::InvalidInput {
        what: what.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing_refusals_have_their_own_kinds() {
        let v = |field: &str, reason: &'static str| {
            OnePassError::from(Error::Validation(onepass_core::ValidationError {
                field: field.into(),
                reason,
            }))
        };
        assert_eq!(v("role", "read only"), OnePassError::ReadOnlyRole);
        assert_eq!(
            v("contact", "not verified"),
            OnePassError::ContactNotVerified
        );
        assert_eq!(
            v("proof", "in person required"),
            OnePassError::ContactNotVerified
        );
        assert_eq!(
            v("vault", "identity pending"),
            OnePassError::IdentityPending
        );
        assert_eq!(
            OnePassError::from(Error::Integrity(IntegrityError::MembershipFork)),
            OnePassError::MembershipFork
        );
        assert!(matches!(
            v("role", "manager only"),
            OnePassError::Validation { .. }
        ));
    }

    #[test]
    fn org_integrity_kinds_are_snake_case() {
        for (e, k) in [
            (IntegrityError::OrgLineageRollback, "org_lineage_rollback"),
            (IntegrityError::OrgLineageFork, "org_lineage_fork"),
            (IntegrityError::OrgQuorum, "org_quorum"),
            (IntegrityError::OrgRosterRollback, "org_roster_rollback"),
            (IntegrityError::OrgRosterFork, "org_roster_fork"),
            (IntegrityError::OrgRoleDenied, "org_role_denied"),
            (IntegrityError::OrgSsoToken, "org_sso_token"),
            (IntegrityError::OrgSsoRollback, "org_sso_rollback"),
            (IntegrityError::OrgSsoRequired, "org_sso_required"),
        ] {
            assert_eq!(
                OnePassError::from(Error::Integrity(e)),
                OnePassError::Integrity { kind: k.into() }
            );
        }
        assert_eq!(
            OnePassError::from(Error::Integrity(IntegrityError::OrgPinMismatch)),
            OnePassError::OrgPinMismatch
        );
    }

    #[test]
    fn org_store_taken_is_conflict() {
        assert_eq!(
            OnePassError::from(OrgStoreError::Taken),
            OnePassError::Conflict
        );
        assert_eq!(
            OnePassError::from(OrgStoreError::Contended),
            OnePassError::Conflict
        );
        assert_eq!(
            OnePassError::from(OrgStoreError::Mailbox(onepass_mailbox::MailboxError::Stale)),
            OnePassError::ClockSkew
        );
    }

    #[test]
    fn store_detail_is_dropped() {
        let e: OnePassError = Error::Store("secret".into()).into();
        assert_eq!(e, OnePassError::Store);
        assert!(!format!("{e:?}{e}").contains("secret"));
    }

    /// Task 17: each new state of key rotation v2 has its own kind.
    #[test]
    fn rotation_errors_have_their_own_kinds() {
        assert_eq!(OnePassError::from(Error::ReadOnly), OnePassError::ReadOnly);
        assert_eq!(
            OnePassError::from(Error::OutdatedKit {
                rotator: "iPhone de Camille".into(),
                at: 42,
            }),
            OnePassError::OutdatedKit {
                rotator: "iPhone de Camille".into(),
                at: 42,
            }
        );
        let quarantined = onepass_core::ValidationError {
            field: "device".into(),
            reason: "quarantined",
        };
        assert_eq!(
            OnePassError::from(Error::Validation(quarantined)),
            OnePassError::Quarantined
        );
        let other = onepass_core::ValidationError {
            field: "device".into(),
            reason: "not current",
        };
        assert!(matches!(
            OnePassError::from(Error::Validation(other)),
            OnePassError::Validation { .. }
        ));
    }

    #[test]
    fn integrity_kinds_are_snake_case() {
        let e: OnePassError = Error::Integrity(IntegrityError::ManifestRollback).into();
        assert_eq!(
            e,
            OnePassError::Integrity {
                kind: "manifest_rollback".into()
            }
        );
        let e: OnePassError = Error::Integrity(IntegrityError::EpochRollback).into();
        assert_eq!(
            e,
            OnePassError::Integrity {
                kind: "epoch_rollback".into()
            }
        );
    }
}
