use std::fmt;

/// Which integrity check failed. Never carries data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityError {
    Commitment,
    Aead,
    Signature,
    ManifestRollback,
    ManifestMissingItem,
    ManifestUnexpectedItem,
    ManifestItemMismatch,
    ParamsUnsigned,
    ParamsDowngrade,
    WrongKind,
    WrongContext,
    /// A vault this device already read has no key record any more.
    VaultMissing,
    /// The restore epoch record is older than the one this device accepted,
    /// missing while this device accepted one, or bound to another account.
    EpochRollback,
    /// Account params older than the epoch this device already accepted.
    ParamsRollback,
    /// A device list older than the one this device already accepted, a
    /// fork of it, or none where one was accepted.
    DeviceListRollback,
    /// A vault list older than the one this device already accepted, a
    /// fork of it, or none where one was accepted.
    VaultListRollback,
    /// A remote approval message whose signature does not verify under any
    /// active key of its sender.
    RemoteSignature,
    /// A remote request or response outside its validity window.
    RemoteExpired,
    /// A remote request this device already accepted.
    RemoteReplay,
    /// A remote message from a device that is not in the approver list.
    RemoteUnknownDevice,
    /// A remote message addressed to another device.
    RemoteWrongRecipient,
    /// A remote response to no pending request (or from the wrong phone).
    RemoteUnknownRequest,
    /// A contact book older than the one this device already accepted, or
    /// a fork of it.
    ContactBookRollback,
    /// A membership record older than the one this device already
    /// accepted.
    MembershipRollback,
    /// Two different memberships at one sequence.
    MembershipFork,
    /// A family record older than the one this device already accepted.
    FamilyRollback,
    /// A `SyncHome` older than the one this device already accepted, or a
    /// fork of it (`crate::synchome`).
    SyncHomeRollback,
    /// An org lineage older than the one this device already accepted.
    OrgLineageRollback,
    /// Two different org lineage records at one generation.
    OrgLineageFork,
    /// An org change without the owner quorum.
    OrgQuorum,
    /// An org roster older than the one this device already accepted.
    OrgRosterRollback,
    /// Two different org rosters at one sequence.
    OrgRosterFork,
    /// An org change the signer's role does not allow.
    OrgRoleDenied,
    /// The org fingerprint changed from the pinned one.
    OrgPinMismatch,
    /// An OIDC ID token refused (signature, issuer, audience, time, nonce
    /// or domain), with no detail on purpose.
    OrgSsoToken,
    /// An org SSO configuration older than the one this device already
    /// accepted, or a fork of it.
    OrgSsoRollback,
    /// The org's SSO configuration requires an IdP proof the join request
    /// does not carry or that does not verify.
    OrgSsoRequired,
}

impl fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Commitment => "key commitment mismatch",
            Self::Aead => "authenticated decryption failed",
            Self::Signature => "signature verification failed",
            Self::ManifestRollback => "manifest rollback detected",
            Self::ManifestMissingItem => "manifest lists an item that is missing",
            Self::ManifestUnexpectedItem => "item is not listed in the manifest",
            Self::ManifestItemMismatch => "item does not match the manifest",
            Self::ParamsUnsigned => "parameters are not signed",
            Self::ParamsDowngrade => "parameters downgrade detected",
            Self::WrongKind => "record has an unexpected kind",
            Self::WrongContext => "record is bound to a different context",
            Self::VaultMissing => "a known vault is missing",
            Self::EpochRollback => "restore epoch rolled back or hidden",
            Self::ParamsRollback => "account parameters rollback detected",
            Self::DeviceListRollback => "device list rollback detected",
            Self::VaultListRollback => "vault list rollback detected",
            Self::RemoteSignature => "remote message signature is invalid",
            Self::RemoteExpired => "remote message expired",
            Self::RemoteReplay => "remote request already seen",
            Self::RemoteUnknownDevice => "remote message from an unknown device",
            Self::RemoteWrongRecipient => "remote message for another device",
            Self::RemoteUnknownRequest => "remote response to no pending request",
            Self::ContactBookRollback => "contact book rollback detected",
            Self::MembershipRollback => "membership rollback detected",
            Self::MembershipFork => "membership fork detected",
            Self::FamilyRollback => "family rollback detected",
            Self::SyncHomeRollback => "sync home rollback detected",
            Self::OrgLineageRollback => "org lineage rollback detected",
            Self::OrgLineageFork => "org lineage fork detected",
            Self::OrgQuorum => "org owner quorum not met",
            Self::OrgRosterRollback => "org roster rollback detected",
            Self::OrgRosterFork => "org roster fork detected",
            Self::OrgRoleDenied => "org role does not allow this change",
            Self::OrgPinMismatch => "org fingerprint does not match the pinned one",
            Self::OrgSsoToken => "identity provider token refused",
            Self::OrgSsoRollback => "org sso configuration rollback detected",
            Self::OrgSsoRequired => "org requires a verified sso proof",
        };
        f.write_str(s)
    }
}

/// A rejected input. `field` names the field, never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub field: String,
    pub reason: &'static str,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {}: {}", self.field, self.reason)
    }
}

impl std::error::Error for ValidationError {}

/// Library error. Messages never contain secrets or item content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Crypto,
    WrongPassword,
    Integrity(IntegrityError),
    InvalidFormat(&'static str),
    Validation(ValidationError),
    NotFound,
    /// A conditional write lost a race with another writer: nothing was
    /// overwritten. Reload and retry.
    Conflict,
    /// Storage layer failure. The string must be non-sensitive and produced
    /// by the store layer. It is available through `Debug` only; `Display`
    /// never prints it.
    Store(String),
    /// The device waits for the user's answer to a key rotation (state
    /// `Candidate`, spec R10): it reads, it does not write.
    ReadOnly,
    /// An Emergency Kit whose identity has a visible child in the lineage
    /// (spec 7.5 step 4, R14): the keys changed on `rotator` at `at` (Unix
    /// seconds, the child's `issued_at`). `rotator` is this device's local
    /// name for that device, or `repo::kit::UNKNOWN_ROTATOR`, never a name
    /// read from the server. Restored nothing.
    OutdatedKit {
        rotator: String,
        at: i64,
    },
    /// Guarded Kit (spec `2026-11-20-guarded-kit-design.md`): the account
    /// needs its guard `G` (none given, realms out of reach, wrong password
    /// at the realms with the attempts left, a realm that misbehaved).
    Guard(crate::guarded_kit::GuardError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto => f.write_str("cryptographic operation failed"),
            Self::WrongPassword => f.write_str("wrong password or secret key"),
            Self::Integrity(e) => write!(f, "integrity check failed: {e}"),
            Self::InvalidFormat(what) => write!(f, "invalid format: {what}"),
            Self::Validation(e) => e.fmt(f),
            Self::NotFound => f.write_str("not found"),
            Self::Conflict => f.write_str("concurrent write, retry"),
            Self::Store(_) => f.write_str("store error"),
            Self::ReadOnly => f.write_str("read only until the key rotation is answered"),
            Self::OutdatedKit { .. } => {
                f.write_str("emergency kit outdated: the keys changed since")
            }
            Self::Guard(e) => write!(f, "guarded kit: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Validation(e) => Some(e),
            _ => None,
        }
    }
}

impl From<IntegrityError> for Error {
    fn from(e: IntegrityError) -> Self {
        Self::Integrity(e)
    }
}

impl From<crate::guarded_kit::GuardError> for Error {
    fn from(e: crate::guarded_kit::GuardError) -> Self {
        match e {
            crate::guarded_kit::GuardError::Crypto => Self::Crypto,
            other => Self::Guard(other),
        }
    }
}

impl From<ValidationError> for Error {
    fn from(e: ValidationError) -> Self {
        Self::Validation(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_display_hides_the_detail() {
        let e = Error::Store("secret".into());
        assert!(!e.to_string().contains("secret"));
        assert_eq!(e.to_string(), "store error");
        assert!(format!("{e:?}").contains("secret"));
    }

    #[test]
    fn org_integrity_display() {
        assert_eq!(
            IntegrityError::OrgLineageRollback.to_string(),
            "org lineage rollback detected"
        );
        assert_eq!(
            IntegrityError::OrgLineageFork.to_string(),
            "org lineage fork detected"
        );
        assert_eq!(
            IntegrityError::OrgQuorum.to_string(),
            "org owner quorum not met"
        );
        assert_eq!(
            IntegrityError::OrgRosterRollback.to_string(),
            "org roster rollback detected"
        );
        assert_eq!(
            IntegrityError::OrgRosterFork.to_string(),
            "org roster fork detected"
        );
        assert_eq!(
            IntegrityError::OrgRoleDenied.to_string(),
            "org role does not allow this change"
        );
        assert_eq!(
            IntegrityError::OrgPinMismatch.to_string(),
            "org fingerprint does not match the pinned one"
        );
    }

    #[test]
    fn conflict_display() {
        assert_eq!(Error::Conflict.to_string(), "concurrent write, retry");
        assert_eq!(
            Error::ReadOnly.to_string(),
            "read only until the key rotation is answered"
        );
        let outdated = Error::OutdatedKit {
            rotator: "iPhone de Quentin".into(),
            at: 1,
        };
        assert_eq!(
            outdated.to_string(),
            "emergency kit outdated: the keys changed since"
        );
        assert_eq!(
            IntegrityError::VaultMissing.to_string(),
            "a known vault is missing"
        );
        assert_eq!(
            IntegrityError::EpochRollback.to_string(),
            "restore epoch rolled back or hidden"
        );
        assert_eq!(
            IntegrityError::ParamsRollback.to_string(),
            "account parameters rollback detected"
        );
    }
}
