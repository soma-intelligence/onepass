//! Wireless transfer of a few items to a device outside the Apple
//! ecosystem (OP-18, spec `2026-12-04-wireless-transfer-design.md`).
//!
//! The sender shows one QR code per frame. A frame is a link
//! `<base>#CT1.<index>.<count>.<key>.<sealed>`: the fragment never leaves
//! the receiving browser, the static receiver page decrypts it with
//! WebCrypto (AES-256-GCM) and shows the items. Nothing is uploaded and no
//! server is involved. Each frame is self-contained (its own key), so the
//! frames can be scanned in any order.
//!
//! The QR code is the secret: whoever sees it can read it, as whoever
//! sees the revealed password on the sender's screen. The encryption keeps
//! the content out of reach of the hosting server and out of a link
//! preview that drops the fragment, and binds each frame to its position.

use aws_lc_rs::aead::{AES_256_GCM, Aad as GcmAad, LessSafeKey, Nonce, UnboundKey};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{fill_random, random_array};
use crate::export::plain as plain_value;
use crate::model::{FieldValue, Item};
use crate::{Error, Result};

/// Where the receiver page is served. The fragment carries the frame.
pub const DEFAULT_BASE: &str = "https://somalabs.me/t/";
/// Prefix of a frame fragment.
pub const FRAME_PREFIX: &str = "CT1";
/// Longest link per QR code: a version 25-ish code that phone cameras read
/// at arm's length.
pub const MAX_LINK: usize = 1200;
/// Most frames per transfer.
pub const MAX_FRAMES: usize = 16;
/// How long a frame is shown as valid by the receiver (a convenience: the
/// key is in the frame, an old photo still decrypts).
pub const TTL_SECS: i64 = 600;

const AAD_LABEL: &[u8] = b"cleon/transfer/v1";
const BAD: Error = Error::InvalidFormat("transfer frame");

/// One field of a transferred item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferField {
    /// Label.
    pub l: String,
    /// Value.
    pub v: String,
    /// Hidden until the receiver taps it (passwords, codes...).
    pub c: bool,
}

/// One transferred item: what a person needs to sign in elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferItem {
    /// Title.
    pub t: String,
    /// Fields.
    pub f: Vec<TransferField>,
    /// Web addresses.
    pub u: Vec<String>,
    /// Notes.
    pub n: String,
}

/// The sealed body of a frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FrameBody {
    /// Expiry, Unix seconds.
    exp: i64,
    items: Vec<TransferItem>,
}

/// The transferable part of `item`: title, text fields (passkeys, SSH
/// private keys, files and locations stay behind), web addresses, notes.
pub fn transfer_item(item: &Item) -> TransferItem {
    let mut f = Vec::new();
    for field in item.sections.iter().flat_map(|s| s.fields.iter()) {
        let concealed = match &field.value {
            FieldValue::Passkey(_)
            | FieldValue::SshKey(_)
            | FieldValue::File(_)
            | FieldValue::Location(_) => continue,
            FieldValue::Concealed(_)
            | FieldValue::Password(_)
            | FieldValue::Otp(_)
            | FieldValue::Mnemonic(_) => true,
            _ => false,
        };
        if let Some(v) = plain_value(&field.value) {
            f.push(TransferField {
                l: field.label.clone(),
                v: v.to_string(),
                c: concealed,
            });
        }
    }
    TransferItem {
        t: item.title.clone(),
        f,
        u: item.urls.iter().map(|u| u.url.clone()).collect(),
        n: item.notes.clone(),
    }
}

fn aad(index: usize, count: usize) -> Vec<u8> {
    let mut a = AAD_LABEL.to_vec();
    a.push(u8::try_from(index).unwrap_or(u8::MAX));
    a.push(u8::try_from(count).unwrap_or(u8::MAX));
    a
}

fn gcm(key: &[u8; 32]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::Crypto)?,
    ))
}

fn seal_frame(base: &str, index: usize, count: usize, body: &FrameBody) -> Result<String> {
    let key = Zeroizing::new(random_array::<32>()?);
    let mut nonce = [0u8; 12];
    fill_random(&mut nonce)?;
    let mut buf = Zeroizing::new(serde_json::to_vec(body).map_err(|_| BAD)?);
    gcm(&key)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            GcmAad::from(aad(index, count)),
            &mut *buf,
        )
        .map_err(|_| Error::Crypto)?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&buf);
    Ok(format!(
        "{base}#{FRAME_PREFIX}.{}.{count}.{}.{}",
        index + 1,
        BASE64URL_NOPAD.encode(&key[..]),
        BASE64URL_NOPAD.encode(&sealed)
    ))
}

/// The links to show as QR codes for `items`, packed in as few frames as
/// fit `MAX_LINK` each. An item too large for one frame, more than
/// `MAX_FRAMES` frames, or no item at all: `Validation("items", ...)`.
pub fn seal_frames(items: &[TransferItem], base: &str, now: i64) -> Result<Vec<Zeroizing<String>>> {
    let refuse = |reason: &'static str| -> Error {
        crate::ValidationError {
            field: "items".into(),
            reason,
        }
        .into()
    };
    if items.is_empty() {
        return Err(refuse("empty"));
    }
    let exp = now.saturating_add(TTL_SECS);
    // Group greedily with a worst-case count (MAX_FRAMES has two digits),
    // then seal each group with its real position.
    let probe = |group: &[TransferItem]| -> Result<usize> {
        let body = FrameBody {
            exp,
            items: group.to_vec(),
        };
        Ok(Zeroizing::new(seal_frame(base, MAX_FRAMES - 1, MAX_FRAMES, &body)?).len())
    };
    let mut groups: Vec<Vec<TransferItem>> = Vec::new();
    let mut current: Vec<TransferItem> = Vec::new();
    for item in items {
        current.push(item.clone());
        if probe(&current)? > MAX_LINK {
            let last = current.pop().ok_or(BAD)?;
            if current.is_empty() {
                return Err(refuse("item too large"));
            }
            groups.push(std::mem::take(&mut current));
            current.push(last);
            if probe(&current)? > MAX_LINK {
                return Err(refuse("item too large"));
            }
        }
    }
    groups.push(current);
    if groups.len() > MAX_FRAMES {
        return Err(refuse("too many items"));
    }
    let count = groups.len();
    groups
        .into_iter()
        .enumerate()
        .map(|(i, items)| seal_frame(base, i, count, &FrameBody { exp, items }).map(Zeroizing::new))
        .collect()
}

/// A frame opened: its position, its expiry and its items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedFrame {
    pub index: usize,
    pub count: usize,
    pub expires_at: i64,
    pub items: Vec<TransferItem>,
}

/// Open a frame link (or its fragment alone). Strict: prefix, five parts,
/// positions in range, key 32 bytes, nonce + tag present, JSON whole.
/// An expired frame still opens: the caller shows the expiry.
pub fn open_frame(link: &str) -> Result<OpenedFrame> {
    if link.len() > 4 * MAX_LINK {
        return Err(BAD);
    }
    let fragment = link.rsplit_once('#').map_or(link, |(_, f)| f);
    let mut parts = fragment.split('.');
    let (Some(FRAME_PREFIX), Some(i), Some(n), Some(k), Some(s), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(BAD);
    };
    let digits = |p: &str| -> Result<usize> {
        if p.is_empty() || p.len() > 2 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD);
        }
        p.parse().map_err(|_| BAD)
    };
    let (index, count) = (digits(i)?, digits(n)?);
    if count == 0 || count > MAX_FRAMES || index == 0 || index > count {
        return Err(BAD);
    }
    let key = Zeroizing::new(BASE64URL_NOPAD.decode(k.as_bytes()).map_err(|_| BAD)?);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(key.as_slice().try_into().map_err(|_| BAD)?);
    let sealed = BASE64URL_NOPAD.decode(s.as_bytes()).map_err(|_| BAD)?;
    if sealed.len() < 12 + 16 {
        return Err(BAD);
    }
    let (nonce, ct) = sealed.split_at(12);
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| BAD)?;
    let mut buf = Zeroizing::new(ct.to_vec());
    let plain = gcm(&key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            GcmAad::from(aad(index - 1, count)),
            &mut buf,
        )
        .map_err(|_| Error::Crypto)?;
    let body: FrameBody = serde_json::from_slice(plain).map_err(|_| BAD)?;
    Ok(OpenedFrame {
        index,
        count,
        expires_at: body.exp,
        items: body.items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Id;
    use crate::model::{ItemType, new_item};

    fn item(title: &str, pw: &str) -> TransferItem {
        TransferItem {
            t: title.into(),
            f: vec![
                TransferField {
                    l: "username".into(),
                    v: "camille@example.com".into(),
                    c: false,
                },
                TransferField {
                    l: "password".into(),
                    v: pw.into(),
                    c: true,
                },
            ],
            u: vec!["https://example.com".into()],
            n: String::new(),
        }
    }

    #[test]
    fn one_frame_round_trip() {
        let links = seal_frames(&[item("Banque", "s3cret!")], DEFAULT_BASE, 1000).unwrap();
        assert_eq!(links.len(), 1);
        assert!(links[0].starts_with("https://somalabs.me/t/#CT1.1.1."));
        assert!(links[0].len() <= MAX_LINK);
        assert!(!links[0].contains("s3cret"));
        let f = open_frame(&links[0]).unwrap();
        assert_eq!((f.index, f.count, f.expires_at), (1, 1, 1000 + TTL_SECS));
        assert_eq!(f.items, vec![item("Banque", "s3cret!")]);
        // The fragment alone opens too.
        let frag = links[0].split_once('#').unwrap().1;
        assert_eq!(open_frame(frag).unwrap().items.len(), 1);
    }

    #[test]
    fn many_items_split_into_frames_in_order() {
        let items: Vec<_> = (0..20)
            .map(|i| item(&format!("Site {i}"), &"x".repeat(30)))
            .collect();
        let links = seal_frames(&items, DEFAULT_BASE, 0).unwrap();
        assert!(links.len() > 1);
        let mut back = Vec::new();
        for (i, l) in links.iter().enumerate() {
            assert!(l.len() <= MAX_LINK);
            let f = open_frame(l).unwrap();
            assert_eq!((f.index, f.count), (i + 1, links.len()));
            back.extend(f.items);
        }
        assert_eq!(back, items);
    }

    #[test]
    fn refuses_empty_too_large_and_too_many() {
        assert!(seal_frames(&[], DEFAULT_BASE, 0).is_err());
        let mut big = item("Big", "p");
        big.n = "n".repeat(MAX_LINK);
        assert!(seal_frames(&[big], DEFAULT_BASE, 0).is_err());
        let many: Vec<_> = (0..400)
            .map(|i| item(&format!("S{i}"), &"y".repeat(60)))
            .collect();
        assert!(seal_frames(&many, DEFAULT_BASE, 0).is_err());
    }

    #[test]
    fn tampering_and_bad_shapes_fail() {
        let link = seal_frames(&[item("A", "b")], DEFAULT_BASE, 0)
            .unwrap()
            .remove(0);
        let frag = link.split_once('#').unwrap().1.to_string();
        let parts: Vec<&str> = frag.split('.').collect();
        // Moved to another position: the AAD no longer matches.
        let moved = format!("CT1.2.2.{}.{}", parts[3], parts[4]);
        assert!(open_frame(&moved).is_err());
        // A flipped ciphertext byte.
        let mut sealed = BASE64URL_NOPAD.decode(parts[4].as_bytes()).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        let flipped = format!("CT1.1.1.{}.{}", parts[3], BASE64URL_NOPAD.encode(&sealed));
        assert!(open_frame(&flipped).is_err());
        for bad in [
            "",
            "CT1",
            "CT2.1.1.a.b",
            "CT1.0.1.a.b",
            "CT1.2.1.a.b",
            "CT1.1.17.a.b",
            "CT1.1.1.a.b.c",
            "CT1.01x.1.a.b",
            "CT1.1.1.AAAA.AAAA",
        ] {
            assert!(open_frame(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn transfer_item_keeps_text_and_drops_passkeys() {
        let mut it = new_item(ItemType::Login, Id::new(), "Exemple");
        it.field_mut("username").unwrap().value = FieldValue::Text("camille".into());
        it.field_mut("password").unwrap().value = FieldValue::Password(Zeroizing::new("pw".into()));
        let t = transfer_item(&it);
        assert_eq!(t.t, "Exemple");
        assert!(t.f.iter().any(|f| f.v == "camille" && !f.c));
        assert!(t.f.iter().any(|f| f.v == "pw" && f.c));
    }

    /// Prints a fresh vector for `web/transfer/test/vector.txt`:
    /// `cargo test -p onepass-core --lib transfer_link::tests::print_vector -- --ignored --nocapture`.
    #[test]
    #[ignore = "prints the receiver page vector"]
    fn print_vector() {
        let mut it = new_item(ItemType::Login, Id::new(), "Exemple");
        it.field_mut("username").unwrap().value = FieldValue::Text("camille".into());
        it.field_mut("password").unwrap().value = FieldValue::Password(Zeroizing::new("pw".into()));
        let links = seal_frames(&[transfer_item(&it)], DEFAULT_BASE, 0).unwrap();
        println!("VECTOR {}", links[0].as_str());
    }

    /// The vector the receiver page's tests decrypt (web/transfer tests).
    #[test]
    fn vector_for_the_receiver_page_opens() {
        let v = include_str!("../../../web/transfer/test/vector.txt").trim();
        let f = open_frame(v).unwrap();
        assert_eq!(f.items[0].t, "Exemple");
    }
}
