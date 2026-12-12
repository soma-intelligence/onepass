//! Hardware-key gate of a high-security vault (spec
//! `2026-12-04-hardware-key-vault-design.md`, OP-17).
//!
//! A gated vault stores, in place of the KEM envelope of its vault key,
//! `"OPHG" || 0x01 || postcard(GatedEnvelope)`. The envelope holds the KEM
//! envelope sealed under a random gate key `G`, and `G` wrapped once per
//! registered hardware key (a FIDO2 PRF / `hmac-secret` output for the
//! slot's salt) and once under a recovery code. Without `G` the KEM
//! envelope, hence the vault key, is out of reach even with the account
//! keys.

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::key::hkdf32;
use crate::crypto::{Aad, BlobKind, SymmetricKey, open, random_array, seal};
use crate::{Error, Id, Result};

/// Leading bytes of a gated vault key record.
pub const GATE_MAGIC: &[u8; 4] = b"OPHG";
/// The only gated envelope version.
pub const GATE_VERSION: u8 = 1;
/// Most hardware keys per vault.
pub const MAX_SLOTS: usize = 8;
/// Longest credential id (CTAP2 allows 1023 bytes).
pub const MAX_CREDENTIAL_ID: usize = 1023;
/// Longest slot label, in bytes.
pub const MAX_LABEL: usize = 64;
/// Largest sealed field of an envelope (the inner KEM envelope is about
/// 1.7 KB; a wrapped 32-byte key is 306 bytes).
const MAX_SEALED: usize = 8192;
/// Length of the PRF output a slot needs.
pub const PRF_OUTPUT_LEN: usize = 32;
/// Bytes of a recovery code (160 bits).
pub const RECOVERY_LEN: usize = 20;

/// Slot kind: FIDO2 PRF / `hmac-secret` (the only one accepted).
pub const SLOT_FIDO2_PRF: u8 = 1;
/// Slot kind reserved for the YubiKey OTP challenge-response (refused).
pub const SLOT_OTP_HMAC_SHA1: u8 = 2;

const SLOT_INFO: &[u8] = b"onepass/hwgate/slot/v1";
const RECOVERY_INFO: &[u8] = b"onepass/hwgate/recovery/v1";
const SCHEMA: u16 = 1;

const BAD: Error = Error::InvalidFormat("gated envelope");

/// The gate key `G` of a vault, wiped on drop.
pub struct GateKey(SymmetricKey);

impl GateKey {
    fn generate() -> Result<GateKey> {
        Ok(GateKey(SymmetricKey::generate()?))
    }

    /// Explicit copy. `Clone` is deliberately not implemented.
    pub fn duplicate(&self) -> GateKey {
        GateKey(self.0.duplicate())
    }

    #[cfg(test)]
    fn same_as(&self, other: &GateKey) -> bool {
        self.0.expose() == other.0.expose()
    }
}

impl std::fmt::Debug for GateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GateKey(**)")
    }
}

/// A recovery code: 20 random bytes, shown as 32 base32 characters in
/// eight groups of four.
pub struct RecoveryCode(Zeroizing<[u8; RECOVERY_LEN]>);

impl RecoveryCode {
    fn generate() -> Result<RecoveryCode> {
        Ok(RecoveryCode(Zeroizing::new(random_array()?)))
    }

    /// `ABCD-EFGH-...`: what the user writes down.
    pub fn display(&self) -> Zeroizing<String> {
        let mut plain = Zeroizing::new(BASE32_NOPAD.encode(&self.0[..]));
        let mut out = Zeroizing::new(String::with_capacity(39));
        for (i, c) in plain.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        plain.zeroize();
        out
    }

    /// Parse what the user typed: case, spaces and dashes ignored, the
    /// letters O, I and L read as 0, 1 and 1 are not accepted (base32 has
    /// no 0 or 1: a typo is refused, never guessed).
    pub fn parse(text: &str) -> Result<RecoveryCode> {
        let clean: Zeroizing<String> = Zeroizing::new(
            text.chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        if clean.len() != 32 {
            return Err(Error::InvalidFormat("recovery code"));
        }
        let bytes = Zeroizing::new(
            BASE32_NOPAD
                .decode(clean.as_bytes())
                .map_err(|_| Error::InvalidFormat("recovery code"))?,
        );
        let mut out = Zeroizing::new([0u8; RECOVERY_LEN]);
        if bytes.len() != RECOVERY_LEN {
            return Err(Error::InvalidFormat("recovery code"));
        }
        out.copy_from_slice(&bytes);
        Ok(RecoveryCode(out))
    }
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(**)")
    }
}

/// One registered hardware key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateSlot {
    pub kind: u8,
    #[serde(with = "serde_bytes")]
    pub credential_id: Vec<u8>,
    pub label: String,
    /// The PRF input the key is asked for.
    pub salt: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub wrapped: Vec<u8>,
}

/// A new hardware key to register: its credential, a label, the salt it
/// was asked for and its PRF output for that salt.
pub struct NewSlot<'a> {
    pub credential_id: &'a [u8],
    pub label: &'a str,
    pub salt: [u8; 32],
    pub prf_output: &'a [u8],
}

/// The gated form of a vault key envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatedEnvelope {
    pub vault_id: Id,
    pub slots: Vec<GateSlot>,
    pub recovery_salt: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub recovery: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub inner: Vec<u8>,
}

fn aad(vault_id: Id) -> Aad {
    Aad {
        blob_id: vault_id,
        vault_id: Some(vault_id),
        schema: SCHEMA,
    }
}

fn slot_kek(
    vault_id: Id,
    salt: &[u8; 32],
    credential_id: &[u8],
    prf: &[u8],
) -> Result<SymmetricKey> {
    if prf.len() != PRF_OUTPUT_LEN {
        return Err(Error::InvalidFormat("prf output"));
    }
    hkdf32(salt, prf, &[SLOT_INFO, &vault_id.0, credential_id])
}

fn recovery_kek(vault_id: Id, salt: &[u8; 32], code: &RecoveryCode) -> Result<SymmetricKey> {
    hkdf32(salt, &code.0[..], &[RECOVERY_INFO, &vault_id.0])
}

fn check_new_slot(slot: &NewSlot<'_>) -> Result<()> {
    if slot.credential_id.is_empty() || slot.credential_id.len() > MAX_CREDENTIAL_ID {
        return Err(Error::InvalidFormat("credential id"));
    }
    if slot.label.len() > MAX_LABEL {
        return Err(Error::InvalidFormat("key label"));
    }
    if slot.prf_output.len() != PRF_OUTPUT_LEN {
        return Err(Error::InvalidFormat("prf output"));
    }
    Ok(())
}

/// A PRF output or recovery code that opens nothing: a user mistake (the
/// wrong key, a typo), never reported as tampering, which would close the
/// session. A damaged slot reads the same: the two cannot be told apart.
pub fn wrong_key() -> Error {
    crate::ValidationError {
        field: "hardware key".into(),
        reason: "wrong key or recovery code",
    }
    .into()
}

fn open_key(kek: &SymmetricKey, vault_id: Id, sealed: &[u8]) -> Result<GateKey> {
    let plain =
        open(kek, BlobKind::HardwareGate, &aad(vault_id), sealed).map_err(|_| wrong_key())?;
    if plain.len() != 32 {
        return Err(BAD);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&plain);
    Ok(GateKey(SymmetricKey::from_bytes(key)))
}

/// Whether a vault key record holds a gated envelope (its magic), whatever
/// the rest.
pub fn is_gated(record: &[u8]) -> bool {
    record.starts_with(GATE_MAGIC)
}

/// Gate the KEM envelope `kem_envelope` of vault `vault_id` behind the
/// hardware key `slot`. Returns the envelope, its recovery code and its
/// gate key.
pub fn gate(
    vault_id: Id,
    kem_envelope: &[u8],
    slot: NewSlot<'_>,
) -> Result<(GatedEnvelope, RecoveryCode, GateKey)> {
    check_new_slot(&slot)?;
    let g = GateKey::generate()?;
    let code = RecoveryCode::generate()?;
    let recovery_salt = random_array()?;
    let recovery = seal(
        &recovery_kek(vault_id, &recovery_salt, &code)?,
        BlobKind::HardwareGate,
        &aad(vault_id),
        g.0.expose(),
    )?;
    let inner = seal(&g.0, BlobKind::HardwareGate, &aad(vault_id), kem_envelope)?;
    let mut env = GatedEnvelope {
        vault_id,
        slots: Vec::new(),
        recovery_salt,
        recovery,
        inner,
    };
    env.push_slot(&g, slot)?;
    Ok((env, code, g))
}

impl GatedEnvelope {
    fn push_slot(&mut self, g: &GateKey, slot: NewSlot<'_>) -> Result<()> {
        check_new_slot(&slot)?;
        if self.slots.len() >= MAX_SLOTS {
            return Err(Error::InvalidFormat("too many hardware keys"));
        }
        if self
            .slots
            .iter()
            .any(|s| s.credential_id == slot.credential_id)
        {
            return Err(Error::Conflict);
        }
        let kek = slot_kek(
            self.vault_id,
            &slot.salt,
            slot.credential_id,
            slot.prf_output,
        )?;
        let wrapped = seal(
            &kek,
            BlobKind::HardwareGate,
            &aad(self.vault_id),
            g.0.expose(),
        )?;
        self.slots.push(GateSlot {
            kind: SLOT_FIDO2_PRF,
            credential_id: slot.credential_id.to_vec(),
            label: slot.label.to_owned(),
            salt: slot.salt,
            wrapped,
        });
        Ok(())
    }

    /// `G` from the PRF output of the key `credential_id` for its slot's
    /// salt. An unknown credential is `NotFound`; a wrong output fails to
    /// open (`Integrity` or `Crypto`).
    pub fn open_with_prf(&self, credential_id: &[u8], prf_output: &[u8]) -> Result<GateKey> {
        let slot = self
            .slots
            .iter()
            .find(|s| s.credential_id == credential_id)
            .ok_or(Error::NotFound)?;
        let kek = slot_kek(self.vault_id, &slot.salt, &slot.credential_id, prf_output)?;
        let g = open_key(&kek, self.vault_id, &slot.wrapped)?;
        self.check(&g)?;
        Ok(g)
    }

    /// `G` from the recovery code.
    pub fn open_with_recovery(&self, code: &RecoveryCode) -> Result<GateKey> {
        let kek = recovery_kek(self.vault_id, &self.recovery_salt, code)?;
        let g = open_key(&kek, self.vault_id, &self.recovery)?;
        self.check(&g)?;
        Ok(g)
    }

    /// Proves `g` opens the inner envelope (a slot wrapping another key is
    /// refused at once, not at the next vault open).
    fn check(&self, g: &GateKey) -> Result<()> {
        self.inner_envelope(g).map(|_| ())
    }

    /// The KEM envelope of the vault key.
    pub fn inner_envelope(&self, g: &GateKey) -> Result<Zeroizing<Vec<u8>>> {
        open(
            &g.0,
            BlobKind::HardwareGate,
            &aad(self.vault_id),
            &self.inner,
        )
    }

    /// Register one more hardware key (at most `MAX_SLOTS`; a credential
    /// already registered is `Conflict`).
    pub fn add_slot(&mut self, g: &GateKey, slot: NewSlot<'_>) -> Result<()> {
        self.check(g)?;
        self.push_slot(g, slot)
    }

    /// Forget the key `credential_id`. The last key is never removed.
    pub fn remove_slot(&mut self, credential_id: &[u8]) -> Result<()> {
        let at = self
            .slots
            .iter()
            .position(|s| s.credential_id == credential_id)
            .ok_or(Error::NotFound)?;
        if self.slots.len() == 1 {
            return Err(Error::InvalidFormat("last hardware key"));
        }
        self.slots.remove(at);
        Ok(())
    }

    /// A new recovery code; the old one opens nothing any more.
    pub fn renew_recovery(&mut self, g: &GateKey) -> Result<RecoveryCode> {
        self.check(g)?;
        let code = RecoveryCode::generate()?;
        let salt = random_array()?;
        self.recovery = seal(
            &recovery_kek(self.vault_id, &salt, &code)?,
            BlobKind::HardwareGate,
            &aad(self.vault_id),
            g.0.expose(),
        )?;
        self.recovery_salt = salt;
        Ok(code)
    }

    /// The same gate over a new KEM envelope (a key rotation re-creates the
    /// vault key): slots and recovery unchanged.
    pub fn regate(&self, g: &GateKey, kem_envelope: &[u8]) -> Result<GatedEnvelope> {
        self.check(g)?;
        let mut next = self.clone();
        next.inner = seal(
            &g.0,
            BlobKind::HardwareGate,
            &aad(self.vault_id),
            kem_envelope,
        )?;
        Ok(next)
    }

    /// `"OPHG" || 0x01 || postcard(self)`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let body = postcard::to_allocvec(self).map_err(|_| BAD)?;
        let mut out = Vec::with_capacity(5 + body.len());
        out.extend_from_slice(GATE_MAGIC);
        out.push(GATE_VERSION);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Strict decode of a vault key record that may come from a hostile
    /// store: magic, version, the whole buffer, every bound. `vault_id`
    /// must match the record's id.
    pub fn decode(record: &[u8], vault_id: Id) -> Result<GatedEnvelope> {
        let body = record
            .strip_prefix(GATE_MAGIC)
            .and_then(|r| r.strip_prefix(&[GATE_VERSION]))
            .ok_or(BAD)?;
        let env: GatedEnvelope = match postcard::take_from_bytes(body) {
            Ok((env, [])) => env,
            _ => return Err(BAD),
        };
        if env.vault_id != vault_id
            || env.slots.is_empty()
            || env.slots.len() > MAX_SLOTS
            || env.recovery.len() > MAX_SEALED
            || env.inner.len() > MAX_SEALED
        {
            return Err(BAD);
        }
        for (i, s) in env.slots.iter().enumerate() {
            if s.kind != SLOT_FIDO2_PRF
                || s.credential_id.is_empty()
                || s.credential_id.len() > MAX_CREDENTIAL_ID
                || s.label.len() > MAX_LABEL
                || s.wrapped.len() > MAX_SEALED
                || env.slots[..i]
                    .iter()
                    .any(|o| o.credential_id == s.credential_id)
            {
                return Err(BAD);
            }
        }
        Ok(env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &[u8] = b"a kem envelope stands here";

    fn prf(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    fn slot<'a>(cred: &'a [u8], out: &'a [u8; 32]) -> NewSlot<'a> {
        NewSlot {
            credential_id: cred,
            label: "YubiKey 5C",
            salt: [7; 32],
            prf_output: out,
        }
    }

    #[test]
    fn gate_and_open_with_the_key() {
        let v = Id::new();
        let out = prf(1);
        let (env, _code, g) = gate(v, ENV, slot(b"cred-1", &out)).unwrap();
        let back = env.open_with_prf(b"cred-1", &out).unwrap();
        assert!(back.same_as(&g));
        assert_eq!(&env.inner_envelope(&back).unwrap()[..], ENV);
        assert_eq!(env.slots[0].label, "YubiKey 5C");
        assert_eq!(env.slots[0].kind, SLOT_FIDO2_PRF);
    }

    #[test]
    fn wrong_prf_output_or_credential_fails() {
        let v = Id::new();
        let out = prf(1);
        let (env, _, _) = gate(v, ENV, slot(b"cred-1", &out)).unwrap();
        assert_eq!(
            env.open_with_prf(b"cred-1", &prf(2)).err(),
            Some(wrong_key())
        );
        assert_eq!(
            env.open_with_prf(b"cred-2", &out).err(),
            Some(Error::NotFound)
        );
        assert!(env.open_with_prf(b"cred-1", &[1; 31]).is_err());
    }

    #[test]
    fn envelope_is_bound_to_its_vault() {
        let out = prf(1);
        let (env, _, _) = gate(Id::new(), ENV, slot(b"c", &out)).unwrap();
        let bytes = env.encode().unwrap();
        assert!(GatedEnvelope::decode(&bytes, Id::new()).is_err());
        let mut moved = env.clone();
        moved.vault_id = Id::new();
        assert!(moved.open_with_prf(b"c", &out).is_err());
    }

    #[test]
    fn recovery_code_opens_and_round_trips_as_text() {
        let out = prf(1);
        let (env, code, g) = gate(Id::new(), ENV, slot(b"c", &out)).unwrap();
        let text = code.display();
        assert_eq!(text.len(), 39);
        assert_eq!(text.matches('-').count(), 7);
        let typed = text.to_lowercase().replace('-', " ");
        let parsed = RecoveryCode::parse(&typed).unwrap();
        assert!(env.open_with_recovery(&parsed).unwrap().same_as(&g));
        let other = RecoveryCode::generate().unwrap();
        assert_eq!(env.open_with_recovery(&other).err(), Some(wrong_key()));
        assert!(RecoveryCode::parse("ABCD").is_err());
        assert!(RecoveryCode::parse(&"0".repeat(32)).is_err());
    }

    #[test]
    fn add_and_remove_slots() {
        let a = prf(1);
        let b = prf(2);
        let (mut env, _, g) = gate(Id::new(), ENV, slot(b"a", &a)).unwrap();
        env.add_slot(&g, slot(b"b", &b)).unwrap();
        assert!(env.open_with_prf(b"b", &b).unwrap().same_as(&g));
        assert_eq!(
            env.add_slot(&g, slot(b"b", &b)).err(),
            Some(Error::Conflict)
        );
        env.remove_slot(b"a").unwrap();
        assert_eq!(env.open_with_prf(b"a", &a).err(), Some(Error::NotFound));
        assert!(env.remove_slot(b"b").is_err(), "the last key stays");
        assert_eq!(env.remove_slot(b"zz").err(), Some(Error::NotFound));
    }

    #[test]
    fn at_most_eight_slots_and_add_needs_the_real_gate_key() {
        let out = prf(1);
        let (mut env, _, g) = gate(Id::new(), ENV, slot(b"0", &out)).unwrap();
        for i in 1..MAX_SLOTS {
            env.add_slot(&g, slot(&[i as u8], &out)).unwrap();
        }
        assert!(env.add_slot(&g, slot(b"x", &out)).is_err());
        let stranger = GateKey::generate().unwrap();
        let (mut other, _, _) = gate(Id::new(), ENV, slot(b"0", &out)).unwrap();
        assert!(other.add_slot(&stranger, slot(b"y", &out)).is_err());
    }

    #[test]
    fn renewed_recovery_kills_the_old_code() {
        let out = prf(1);
        let (mut env, old, g) = gate(Id::new(), ENV, slot(b"c", &out)).unwrap();
        let new = env.renew_recovery(&g).unwrap();
        assert!(env.open_with_recovery(&old).is_err());
        assert!(env.open_with_recovery(&new).unwrap().same_as(&g));
    }

    #[test]
    fn regate_keeps_slots_and_recovery() {
        let out = prf(1);
        let (env, code, g) = gate(Id::new(), ENV, slot(b"c", &out)).unwrap();
        let next = env.regate(&g, b"another envelope").unwrap();
        let k = next.open_with_prf(b"c", &out).unwrap();
        assert_eq!(&next.inner_envelope(&k).unwrap()[..], b"another envelope");
        assert!(next.open_with_recovery(&code).is_ok());
    }

    #[test]
    fn encode_decode_round_trip_and_strictness() {
        let v = Id::new();
        let out = prf(1);
        let (env, _, _) = gate(v, ENV, slot(b"c", &out)).unwrap();
        let bytes = env.encode().unwrap();
        assert!(is_gated(&bytes));
        assert!(!is_gated(b"plain kem envelope"));
        assert_eq!(GatedEnvelope::decode(&bytes, v).unwrap(), env);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(GatedEnvelope::decode(&trailing, v).is_err());
        assert!(GatedEnvelope::decode(&bytes[..bytes.len() - 1], v).is_err());
        let mut version = bytes.clone();
        version[4] = 2;
        assert!(GatedEnvelope::decode(&version, v).is_err());
        assert!(GatedEnvelope::decode(b"OPHG", v).is_err());
    }

    #[test]
    fn decode_refuses_bad_slots() {
        let v = Id::new();
        let out = prf(1);
        let (env, _, _) = gate(v, ENV, slot(b"c", &out)).unwrap();
        let reencode = |e: &GatedEnvelope| {
            let mut b = GATE_MAGIC.to_vec();
            b.push(GATE_VERSION);
            b.extend(postcard::to_allocvec(e).unwrap());
            b
        };
        let mut otp = env.clone();
        otp.slots[0].kind = SLOT_OTP_HMAC_SHA1;
        assert!(GatedEnvelope::decode(&reencode(&otp), v).is_err());
        let mut none = env.clone();
        none.slots.clear();
        assert!(GatedEnvelope::decode(&reencode(&none), v).is_err());
        let mut dup = env.clone();
        dup.slots.push(dup.slots[0].clone());
        assert!(GatedEnvelope::decode(&reencode(&dup), v).is_err());
        let mut long = env.clone();
        long.slots[0].label = "x".repeat(MAX_LABEL + 1);
        assert!(GatedEnvelope::decode(&reencode(&long), v).is_err());
        let mut big = env;
        big.slots[0].credential_id = vec![1; MAX_CREDENTIAL_ID + 1];
        assert!(GatedEnvelope::decode(&reencode(&big), v).is_err());
    }

    #[test]
    fn new_slot_bounds() {
        let out = prf(1);
        assert!(gate(Id::new(), ENV, slot(b"", &out)).is_err());
        let long = vec![1u8; MAX_CREDENTIAL_ID + 1];
        assert!(gate(Id::new(), ENV, slot(&long, &out)).is_err());
        let mut s = slot(b"c", &out);
        s.label = "an overly long label that goes well past sixty four bytes of text";
        assert!(gate(Id::new(), ENV, s).is_err());
    }
}
