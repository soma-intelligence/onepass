//! TLS bytes of the transport probe (spec 2026-12-04 section 3.3).
//!
//! [`client_hello`] builds a TLS 1.3 ClientHello that offers the hybrid
//! `X25519MLKEM768` group first, with a real throwaway key share, so a
//! server that speaks it picks it. [`parse_server_hello`] reads the first
//! answer of the server: the ServerHello (or HelloRetryRequest), or an
//! alert. The handshake is never finished and the private keys are dropped
//! when [`client_hello`] returns. No I/O: the caller moves the bytes.

use std::borrow::Cow;

use aws_lc_rs::agreement::{PrivateKey, X25519};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};

use crate::crypto::random::fill_random;
use crate::{Error, Result};

/// `X25519MLKEM768` (IANA TLS supported groups).
pub const X25519_MLKEM768: u16 = 0x11EC;
/// `SecP256r1MLKEM768`.
pub const SECP256R1_MLKEM768: u16 = 0x11EB;
/// `SecP384r1MLKEM1024`.
pub const SECP384R1_MLKEM1024: u16 = 0x11ED;
const X25519_GROUP: u16 = 0x001D;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;

/// Bytes of the hybrid share: ML-KEM-768 encapsulation key, then X25519.
pub const HYBRID_SHARE_LEN: usize = 1184 + 32;

/// The fixed random of a HelloRetryRequest (RFC 8446 section 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const CIPHER_SUITES: [u16; 9] = [
    0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
];
const SIGNATURE_ALGORITHMS: [u16; 9] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807,
];
const GROUPS: [u16; 4] = [X25519_MLKEM768, X25519_GROUP, SECP256R1, SECP384R1];
const CLASSIC_GROUPS: [u16; 3] = [X25519_GROUP, SECP256R1, SECP384R1];

/// Largest TLS record body accepted (2^14 plus the TLS 1.3 expansion).
const MAX_RECORD: usize = 16384 + 256;

/// A key exchange group chosen by a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// A hybrid group with ML-KEM: post-quantum.
    Hybrid(u16),
    Classic(u16),
}

impl Group {
    pub fn from_code(code: u16) -> Group {
        match code {
            X25519_MLKEM768 | SECP256R1_MLKEM768 | SECP384R1_MLKEM1024 => Group::Hybrid(code),
            _ => Group::Classic(code),
        }
    }

    pub fn code(self) -> u16 {
        match self {
            Group::Hybrid(c) | Group::Classic(c) => c,
        }
    }

    pub fn name(self) -> Cow<'static, str> {
        match self.code() {
            X25519_MLKEM768 => "X25519MLKEM768".into(),
            SECP256R1_MLKEM768 => "SecP256r1MLKEM768".into(),
            SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024".into(),
            X25519_GROUP => "x25519".into(),
            SECP256R1 => "secp256r1".into(),
            SECP384R1 => "secp384r1".into(),
            other => format!("0x{other:04X}").into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
    Other(u16),
}

impl TlsVersion {
    fn from_code(code: u16) -> TlsVersion {
        match code {
            0x0301 => TlsVersion::Tls10,
            0x0302 => TlsVersion::Tls11,
            0x0303 => TlsVersion::Tls12,
            0x0304 => TlsVersion::Tls13,
            other => TlsVersion::Other(other),
        }
    }

    /// `"1.3"`, `"1.2"`... as shown to the user.
    pub fn label(self) -> Cow<'static, str> {
        match self {
            TlsVersion::Tls10 => "1.0".into(),
            TlsVersion::Tls11 => "1.1".into(),
            TlsVersion::Tls12 => "1.2".into(),
            TlsVersion::Tls13 => "1.3".into(),
            TlsVersion::Other(c) => format!("0x{c:04X}").into(),
        }
    }
}

/// What the ServerHello says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHelloInfo {
    pub version: TlsVersion,
    /// The key share group (TLS 1.3 only; `None` for older versions, whose
    /// group is in a later message).
    pub group: Option<Group>,
    /// A HelloRetryRequest: the server asks for a share of `group`.
    pub retry: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed {
    /// More bytes are needed.
    Incomplete,
    Hello(ServerHelloInfo),
    Alert {
        level: u8,
        description: u8,
    },
    Malformed,
}

/// A new ClientHello record for `host` (ASCII, IDNA already applied) that
/// offers `X25519MLKEM768` first.
pub fn client_hello(host: &str) -> Result<Vec<u8>> {
    build_client_hello(host, true)
}

/// The fallback ClientHello: classic groups and an `x25519` share only, for
/// servers that drop a large first flight (seen on a TLS 1.2 bank). A reply
/// to it after no usable reply to [`client_hello`] means a classic site.
pub fn client_hello_classic(host: &str) -> Result<Vec<u8>> {
    build_client_hello(host, false)
}

/// ML-KEM-768 encapsulation key then X25519 public key; the private halves
/// are dropped on return.
fn hybrid_share() -> Result<Vec<u8>> {
    let mlkem = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| Error::Crypto)?;
    let ek = mlkem.encapsulation_key().map_err(|_| Error::Crypto)?;
    let ek_bytes = ek.key_bytes().map_err(|_| Error::Crypto)?;
    let x = PrivateKey::generate(&X25519).map_err(|_| Error::Crypto)?;
    let x_pub = x.compute_public_key().map_err(|_| Error::Crypto)?;
    let mut hybrid = Vec::with_capacity(HYBRID_SHARE_LEN);
    hybrid.extend_from_slice(ek_bytes.as_ref());
    hybrid.extend_from_slice(x_pub.as_ref());
    if hybrid.len() != HYBRID_SHARE_LEN {
        return Err(Error::Crypto);
    }
    Ok(hybrid)
}

fn build_client_hello(host: &str, offer_pq: bool) -> Result<Vec<u8>> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err(Error::InvalidFormat("probe host"));
    }
    let mut random = [0u8; 32];
    fill_random(&mut random)?;
    let mut session_id = [0u8; 32];
    fill_random(&mut session_id)?;

    // Throwaway keys: only the public halves leave this function.
    let hybrid = if offer_pq {
        Some(hybrid_share()?)
    } else {
        None
    };
    let x2 = PrivateKey::generate(&X25519).map_err(|_| Error::Crypto)?;
    let x2_pub = x2.compute_public_key().map_err(|_| Error::Crypto)?;
    let groups: &[u16] = if offer_pq { &GROUPS } else { &CLASSIC_GROUPS };

    let mut ext = Vec::new();
    // server_name
    let mut sni = Vec::new();
    sni.push(0u8);
    put_vec16(&mut sni, host.as_bytes())?;
    let mut sni_list = Vec::new();
    put_vec16(&mut sni_list, &sni)?;
    put_ext(&mut ext, 0x0000, &sni_list)?;
    // supported_groups
    put_ext(&mut ext, 0x000A, &vec16_of_u16(groups)?)?;
    // ec_point_formats: uncompressed
    put_ext(&mut ext, 0x000B, &[1, 0])?;
    // signature_algorithms
    put_ext(&mut ext, 0x000D, &vec16_of_u16(&SIGNATURE_ALGORITHMS)?)?;
    // ALPN
    let mut alpn = Vec::new();
    for p in [&b"h2"[..], &b"http/1.1"[..]] {
        alpn.push(u8::try_from(p.len()).map_err(|_| Error::InvalidFormat("alpn"))?);
        alpn.extend_from_slice(p);
    }
    let mut alpn_list = Vec::new();
    put_vec16(&mut alpn_list, &alpn)?;
    put_ext(&mut ext, 0x0010, &alpn_list)?;
    // supported_versions: TLS 1.3, TLS 1.2
    put_ext(&mut ext, 0x002B, &[4, 0x03, 0x04, 0x03, 0x03])?;
    // psk_key_exchange_modes: psk_dhe_ke
    put_ext(&mut ext, 0x002D, &[1, 1])?;
    // key_share
    let mut shares = Vec::new();
    if let Some(hybrid) = &hybrid {
        put_u16(&mut shares, X25519_MLKEM768);
        put_vec16(&mut shares, hybrid)?;
    }
    put_u16(&mut shares, X25519_GROUP);
    put_vec16(&mut shares, x2_pub.as_ref())?;
    let mut ks = Vec::new();
    put_vec16(&mut ks, &shares)?;
    put_ext(&mut ext, 0x0033, &ks)?;

    let mut body = Vec::new();
    put_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    put_vec16(&mut body, &vec_of_u16(&CIPHER_SUITES))?;
    body.extend_from_slice(&[1, 0]);
    put_vec16(&mut body, &ext)?;

    let mut hs = vec![1u8];
    put_u24(&mut hs, body.len())?;
    hs.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    put_vec16(&mut record, &hs)?;
    Ok(record)
}

/// Reads the server's first flight in `bytes` (everything received so far).
pub fn parse_server_hello(bytes: &[u8]) -> Parsed {
    let mut rest = bytes;
    let mut hs: Vec<u8> = Vec::new();
    loop {
        let Some((&kind, header)) = rest.split_first() else {
            return Parsed::Incomplete;
        };
        let Some(len_bytes) = header.get(2..4) else {
            return Parsed::Incomplete;
        };
        let len = usize::from(u16::from_be_bytes([
            len_bytes.first().copied().unwrap_or(0),
            len_bytes.get(1).copied().unwrap_or(0),
        ]));
        if len == 0 || len > MAX_RECORD {
            return Parsed::Malformed;
        }
        let Some(body) = header.get(4..4 + len) else {
            return Parsed::Incomplete;
        };
        rest = header.get(4 + len..).unwrap_or(&[]);
        match kind {
            0x15 => {
                return match (body.first(), body.get(1)) {
                    (Some(&level), Some(&description)) => Parsed::Alert { level, description },
                    _ => Parsed::Malformed,
                };
            }
            0x16 => {
                hs.extend_from_slice(body);
                if let Some(done) = handshake_message(&hs) {
                    return done;
                }
            }
            _ => return Parsed::Malformed,
        }
    }
}

/// The ServerHello at the start of `hs`, or `None` when it is not whole yet.
fn handshake_message(hs: &[u8]) -> Option<Parsed> {
    let mut r = Reader(hs);
    let kind = r.u8()?;
    if kind != 2 {
        return Some(Parsed::Malformed);
    }
    let len = r.u24()?;
    let body = r.take(len)?;
    Some(server_hello(body).unwrap_or(Parsed::Malformed))
}

fn server_hello(body: &[u8]) -> Option<Parsed> {
    let mut r = Reader(body);
    let legacy = r.u16()?;
    let random = r.take(32)?;
    let sid_len = usize::from(r.u8()?);
    r.take(sid_len)?;
    r.u16()?; // cipher suite
    r.u8()?; // compression
    let retry = random == HRR_RANDOM;
    let mut selected: Option<u16> = None;
    let mut group: Option<u16> = None;
    if !r.0.is_empty() {
        let ext_len = usize::from(r.u16()?);
        let mut exts = Reader(r.take(ext_len)?);
        while !exts.0.is_empty() {
            let kind = exts.u16()?;
            let len = usize::from(exts.u16()?);
            let mut data = Reader(exts.take(len)?);
            match kind {
                0x002B => selected = Some(data.u16()?),
                0x0033 => group = Some(data.u16()?),
                _ => {}
            }
        }
    }
    let version = TlsVersion::from_code(selected.unwrap_or(legacy));
    let group = match version {
        TlsVersion::Tls13 => group.map(Group::from_code),
        _ => None,
    };
    Some(Parsed::Hello(ServerHelloInfo {
        version,
        group,
        retry,
    }))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let head = self.0.get(..n)?;
        self.0 = self.0.get(n..)?;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }
    fn u24(&mut self) -> Option<usize> {
        let b = self.take(3)?;
        Some(
            (usize::from(*b.first()?) << 16)
                | (usize::from(*b.get(1)?) << 8)
                | usize::from(*b.get(2)?),
        )
    }
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u24(out: &mut Vec<u8>, v: usize) -> Result<()> {
    let v = u32::try_from(v).map_err(|_| Error::InvalidFormat("tls length"))?;
    if v > 0x00FF_FFFF {
        return Err(Error::InvalidFormat("tls length"));
    }
    let b = v.to_be_bytes();
    out.extend_from_slice(b.get(1..).unwrap_or(&[]));
    Ok(())
}

fn put_vec16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| Error::InvalidFormat("tls length"))?;
    put_u16(out, len);
    out.extend_from_slice(data);
    Ok(())
}

fn put_ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) -> Result<()> {
    put_u16(out, kind);
    put_vec16(out, data)
}

fn vec_of_u16(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn vec16_of_u16(values: &[u16]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    put_vec16(&mut out, &vec_of_u16(values))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Extensions of the ClientHello in `record`, as (type, data).
    fn extensions(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut r = Reader(&record[5..]);
        assert_eq!(r.u8(), Some(1));
        let len = r.u24().unwrap();
        let mut b = Reader(r.take(len).unwrap());
        b.u16().unwrap();
        b.take(32).unwrap();
        let sid = usize::from(b.u8().unwrap());
        b.take(sid).unwrap();
        let cs = usize::from(b.u16().unwrap());
        b.take(cs).unwrap();
        let comp = usize::from(b.u8().unwrap());
        b.take(comp).unwrap();
        let el = usize::from(b.u16().unwrap());
        let mut e = Reader(b.take(el).unwrap());
        assert!(b.0.is_empty());
        let mut out = Vec::new();
        while !e.0.is_empty() {
            let t = e.u16().unwrap();
            let l = usize::from(e.u16().unwrap());
            out.push((t, e.take(l).unwrap().to_vec()));
        }
        out
    }

    #[test]
    fn client_hello_shape() {
        let a = client_hello("example.com").unwrap();
        assert_eq!(a[0], 0x16);
        assert_eq!(&a[1..3], &[0x03, 0x01]);
        assert_eq!(usize::from(u16::from_be_bytes([a[3], a[4]])), a.len() - 5);
        let ext = extensions(&a);
        let sni = &ext.iter().find(|(t, _)| *t == 0).unwrap().1;
        assert!(sni.windows(11).any(|w| w == b"example.com"));
        let versions = &ext.iter().find(|(t, _)| *t == 0x002B).unwrap().1;
        assert_eq!(versions, &[4, 0x03, 0x04, 0x03, 0x03]);
        let ks = &ext.iter().find(|(t, _)| *t == 0x0033).unwrap().1;
        let mut r = Reader(&ks[2..]);
        assert_eq!(r.u16(), Some(X25519_MLKEM768));
        assert_eq!(usize::from(r.u16().unwrap()), HYBRID_SHARE_LEN);
        r.take(HYBRID_SHARE_LEN).unwrap();
        assert_eq!(r.u16(), Some(X25519_GROUP));
        assert_eq!(r.u16(), Some(32));
        let b = client_hello("example.com").unwrap();
        assert_ne!(a, b, "fresh randoms and keys every call");
    }

    #[test]
    fn classic_hello_offers_no_hybrid() {
        let a = client_hello_classic("example.com").unwrap();
        let ext = extensions(&a);
        let groups = &ext.iter().find(|(t, _)| *t == 0x000A).unwrap().1;
        assert_eq!(groups, &[0, 6, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18]);
        let ks = &ext.iter().find(|(t, _)| *t == 0x0033).unwrap().1;
        assert_eq!(ks.len(), 2 + 4 + 32);
        assert!(a.len() < 400, "small first flight");
    }

    #[test]
    fn client_hello_refuses_bad_hosts() {
        assert!(client_hello("").is_err());
        assert!(client_hello("bücher.de").is_err());
        assert!(client_hello(&"a".repeat(254)).is_err());
    }

    /// A ServerHello record with the given random, version extension and
    /// key share extension body.
    fn server_hello_record(random: [u8; 32], ext: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&random);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0]);
        let mut e = Vec::new();
        for (t, d) in ext {
            put_ext(&mut e, *t, d).unwrap();
        }
        put_vec16(&mut body, &e).unwrap();
        let mut hs = vec![2u8];
        put_u24(&mut hs, body.len()).unwrap();
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x03];
        put_vec16(&mut rec, &hs).unwrap();
        rec
    }

    fn share(group: u16, len: usize) -> Vec<u8> {
        let mut d = group.to_be_bytes().to_vec();
        d.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        d.extend(std::iter::repeat_n(7u8, len));
        d
    }

    #[test]
    fn hybrid_server_hello() {
        let rec = server_hello_record(
            [1; 32],
            &[
                (0x002B, vec![0x03, 0x04]),
                (0x0033, share(X25519_MLKEM768, 1120)),
            ],
        );
        assert_eq!(
            parse_server_hello(&rec),
            Parsed::Hello(ServerHelloInfo {
                version: TlsVersion::Tls13,
                group: Some(Group::Hybrid(X25519_MLKEM768)),
                retry: false,
            })
        );
    }

    #[test]
    fn hrr_for_mlkem_is_retry_hybrid() {
        let rec = server_hello_record(
            HRR_RANDOM,
            &[
                (0x002B, vec![0x03, 0x04]),
                (0x0033, X25519_MLKEM768.to_be_bytes().to_vec()),
            ],
        );
        match parse_server_hello(&rec) {
            Parsed::Hello(i) => {
                assert!(i.retry);
                assert_eq!(i.group, Some(Group::Hybrid(X25519_MLKEM768)));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tls12_has_no_group() {
        let rec = server_hello_record([2; 32], &[(0xFF01, vec![0])]);
        assert_eq!(
            parse_server_hello(&rec),
            Parsed::Hello(ServerHelloInfo {
                version: TlsVersion::Tls12,
                group: None,
                retry: false,
            })
        );
    }

    #[test]
    fn alert_is_alert() {
        assert_eq!(
            parse_server_hello(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
            Parsed::Alert {
                level: 2,
                description: 40
            }
        );
    }

    #[test]
    fn other_record_is_malformed() {
        assert_eq!(
            parse_server_hello(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]),
            Parsed::Malformed
        );
        assert_eq!(
            parse_server_hello(b"HTTP/1.1 400 Bad Request\r\n"),
            Parsed::Malformed
        );
    }

    #[test]
    fn split_records_need_more_bytes() {
        let rec = server_hello_record(
            [3; 32],
            &[
                (0x002B, vec![0x03, 0x04]),
                (0x0033, share(X25519_GROUP, 32)),
            ],
        );
        for n in 0..rec.len() {
            assert_eq!(parse_server_hello(&rec[..n]), Parsed::Incomplete, "{n}");
        }
        // The same handshake message in three records.
        let hs = &rec[5..];
        let mut split = Vec::new();
        for part in [&hs[..10], &hs[10..40], &hs[40..]] {
            split.extend_from_slice(&[0x16, 0x03, 0x03]);
            put_vec16(&mut split, part).unwrap();
        }
        assert_eq!(parse_server_hello(&split), parse_server_hello(&rec));
        match parse_server_hello(&split) {
            Parsed::Hello(i) => assert_eq!(i.group, Some(Group::Classic(X25519_GROUP))),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..2000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let len = usize::try_from(s % 600).unwrap();
            let mut buf = Vec::with_capacity(len);
            let mut t = s;
            for _ in 0..len {
                t ^= t << 13;
                t ^= t >> 7;
                t ^= t << 17;
                buf.push(t as u8);
            }
            // Bias half the inputs toward handshake records.
            if s.is_multiple_of(2) && buf.len() > 5 {
                buf[0] = 0x16;
                buf[5] = 2;
            }
            let _ = parse_server_hello(&buf);
        }
    }

    #[test]
    fn group_names() {
        assert_eq!(Group::from_code(0x11EC).name(), "X25519MLKEM768");
        assert_eq!(Group::from_code(0x001D), Group::Classic(0x001D));
        assert_eq!(Group::from_code(0x001D).name(), "x25519");
        assert_eq!(Group::from_code(0x4242).name(), "0x4242");
    }
}

#[cfg(test)]
mod fixture_tests {
    //! Real first flights recorded with `examples/transport_capture.rs`.
    use super::*;

    const CLOUDFLARE: &[u8] = include_bytes!("../../../tests/fixtures/transport/cloudflare_pq.bin");
    const GITHUB: &[u8] = include_bytes!("../../../tests/fixtures/transport/github_x25519.bin");
    const TLS12: &[u8] = include_bytes!("../../../tests/fixtures/transport/tls12.bin");

    fn hello(bytes: &[u8]) -> ServerHelloInfo {
        match parse_server_hello(bytes) {
            Parsed::Hello(i) => i,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cloudflare_is_hybrid() {
        let i = hello(CLOUDFLARE);
        assert_eq!(i.version, TlsVersion::Tls13);
        assert_eq!(i.group, Some(Group::Hybrid(X25519_MLKEM768)));
        assert!(!i.retry);
    }

    #[test]
    fn classic_fixture_is_x25519() {
        let i = hello(GITHUB);
        assert_eq!(i.version, TlsVersion::Tls13);
        assert_eq!(i.group, Some(Group::Classic(X25519_GROUP)));
    }

    #[test]
    fn tls12_fixture_has_no_group() {
        let i = hello(TLS12);
        assert_eq!(i.version, TlsVersion::Tls12);
        assert_eq!(i.group, None);
    }

    #[test]
    fn every_truncation_is_safe() {
        for f in [CLOUDFLARE, GITHUB, TLS12] {
            let full = parse_server_hello(f);
            let mut seen_hello = false;
            for n in 0..=f.len() {
                let p = parse_server_hello(&f[..n]);
                if seen_hello {
                    assert_eq!(p, full, "stable once whole");
                } else if p != Parsed::Incomplete {
                    assert_eq!(p, full);
                    seen_hello = true;
                }
            }
            assert!(seen_hello);
        }
    }
}
