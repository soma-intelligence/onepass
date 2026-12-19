//! The data broker catalog: a signed pack built by `scripts/broker_pack.py` from public records
//! (the California data broker registry) and facts read on brokers' own pages, never from a
//! list under a non-commercial licence. Downloaded whole, like the site pack: never one request
//! per broker. A broker that fails its checks is skipped; the pack is refused only for bad
//! JSON, a wrong `format`, a missing `version` or a cap overrun.

use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::HEXLOWER;
use serde_json::{Map, Value};

use super::emails::normalize;
use crate::{Error, IntegrityError, Result};

pub const FORMAT: u64 = 1;
pub const MAX_PACK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BROKERS: usize = 5000;
const MAX_MANIFEST_BYTES: usize = 16 * 1024;
/// Base64 of a hybrid signature (4691 bytes) is 6256 characters, plus a newline.
const MAX_SIGNATURE_BYTES: usize = 6400;
/// Signature domain of the manifest (`crypto::sign::verify_pack_manifest`).
pub const MANIFEST_DOMAIN: &[u8] = b"onepass/broker-pack/manifest/v2";
const MAX_URL_BYTES: usize = 2048;
const MAX_NAME_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Region {
    Us,
    Eu,
    Uk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    PeopleSearch,
    Marketing,
    Risk,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Email,
    WebForm,
    EmailAndForm,
    Mail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broker {
    pub id: String,
    pub name: String,
    pub domain: Option<String>,
    pub regions: Vec<Region>,
    pub category: Category,
    pub method: Method,
    pub email: Option<String>,
    pub url: Option<String>,
    /// Law names as the pack writes them (`CCPA`, `DELETE_ACT`, `GDPR`, ...).
    pub laws: Vec<String>,
    /// Registered in California: reached by one DROP request.
    pub drop: bool,
    /// The email is the registrant's contact in the registry, not a confirmed deletion channel.
    pub email_is_registry_contact: bool,
    pub requires_id: bool,
    pub captcha: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerPack {
    pub version: u64,
    pub brokers: Vec<Broker>,
}

fn bad(what: &'static str) -> Error {
    Error::InvalidFormat(what)
}

fn id_ok(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn url_ok(s: &str) -> bool {
    s.len() > "https://".len()
        && s.len() <= MAX_URL_BYTES
        && s.starts_with("https://")
        && s.bytes().all(|b| b.is_ascii_graphic())
}

fn domain_ok(d: &str) -> bool {
    d.len() <= 253
        && d.split('.').count() >= 2
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && psl::domain_str(d).is_some()
}

fn text_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_NAME_CHARS && !s.chars().any(char::is_control)
}

fn strings(v: Option<&Value>) -> Option<Vec<String>> {
    match v {
        None => Some(Vec::new()),
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_owned)).collect(),
        Some(_) => None,
    }
}

fn flag(o: &Map<String, Value>, k: &str) -> Option<bool> {
    match o.get(k) {
        None | Some(Value::Null) => Some(false),
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => None,
    }
}

fn parse_broker(o: &Map<String, Value>) -> Option<Broker> {
    let id = o.get("id")?.as_str()?;
    let name = o.get("name")?.as_str()?;
    if !id_ok(id) || !text_ok(name) {
        return None;
    }
    let domain = match o.get("domain") {
        None | Some(Value::Null) => None,
        Some(Value::String(d)) if domain_ok(d) => Some(d.clone()),
        Some(_) => return None,
    };
    let regions = strings(o.get("regions"))?
        .iter()
        .map(|r| match r.as_str() {
            "US" => Some(Region::Us),
            "EU" => Some(Region::Eu),
            "UK" => Some(Region::Uk),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    if regions.is_empty() {
        return None;
    }
    let category = match o.get("category").and_then(Value::as_str)? {
        "people_search" => Category::PeopleSearch,
        "marketing" => Category::Marketing,
        "risk" => Category::Risk,
        "other" => Category::Other,
        _ => return None,
    };
    let method = match o.get("method").and_then(Value::as_str)? {
        "email" => Method::Email,
        "web_form" => Method::WebForm,
        "email_and_form" => Method::EmailAndForm,
        "mail" => Method::Mail,
        _ => return None,
    };
    let email = match o.get("email") {
        None | Some(Value::Null) => None,
        Some(Value::String(e)) => Some(normalize(e)?),
        Some(_) => return None,
    };
    let url = match o.get("url") {
        None | Some(Value::Null) => None,
        Some(Value::String(u)) if url_ok(u) => Some(u.clone()),
        Some(_) => return None,
    };
    if email.is_none() && url.is_none() && method != Method::Mail {
        return None;
    }
    Some(Broker {
        id: id.to_owned(),
        name: name.trim().to_owned(),
        domain,
        regions,
        category,
        method,
        email,
        url,
        laws: strings(o.get("laws"))?,
        drop: flag(o, "drop")?,
        email_is_registry_contact: flag(o, "email_is_registry_contact")?,
        requires_id: flag(o, "requires_id")?,
        captcha: flag(o, "captcha")?,
    })
}

/// Parses a pack (format 1). Brokers keep the pack's order; a duplicate id keeps the first.
pub fn parse(pack: &[u8]) -> Result<BrokerPack> {
    if pack.len() > MAX_PACK_BYTES {
        return Err(bad("broker pack too large"));
    }
    let root: Value = serde_json::from_slice(pack).map_err(|_| bad("broker pack is not JSON"))?;
    let root = root
        .as_object()
        .ok_or(bad("broker pack is not an object"))?;
    if root.get("format").and_then(Value::as_u64) != Some(FORMAT) {
        return Err(bad("broker pack format is not 1"));
    }
    let version = root
        .get("version")
        .and_then(Value::as_u64)
        .ok_or(bad("broker pack has no version"))?;
    let list = root
        .get("brokers")
        .and_then(Value::as_array)
        .ok_or(bad("broker pack has no brokers"))?;
    if list.len() > MAX_BROKERS {
        return Err(bad("broker pack has too many brokers"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let brokers = list
        .iter()
        .filter_map(|b| b.as_object().and_then(parse_broker))
        .filter(|b| seen.insert(b.id.clone()))
        .collect();
    Ok(BrokerPack { version, brokers })
}

fn manifest_pack_name_ok(name: &str) -> bool {
    let Some(digits) = name
        .strip_prefix("cleon-brokers-")
        .and_then(|n| n.strip_suffix(".json"))
    else {
        return false;
    };
    (1..=12).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Verifies a signed pack and returns it: the hybrid ML-DSA-87 + Ed25519 signature (`.sig`:
/// base64 then newline) over the exact manifest bytes under [`MANIFEST_DOMAIN`], with the raw
/// 2624-byte hybrid `public_key` (`HybridVerifyingKey::to_raw`), the manifest's file name,
/// the pack's size and SHA-256, and the pack's version against the manifest's.
pub fn verify_signed(
    manifest: &[u8],
    signature: &[u8],
    pack: &[u8],
    public_key: &[u8],
) -> Result<BrokerPack> {
    let sig_error = || Error::Integrity(IntegrityError::Signature);
    if signature.len() > MAX_SIGNATURE_BYTES || manifest.len() > MAX_MANIFEST_BYTES {
        return Err(sig_error());
    }
    crate::crypto::sign::verify_pack_manifest(MANIFEST_DOMAIN, manifest, signature, public_key)?;
    let manifest: Value =
        serde_json::from_slice(manifest).map_err(|_| bad("broker pack manifest is not JSON"))?;
    if manifest.get("format").and_then(Value::as_u64) != Some(FORMAT) {
        return Err(bad("broker pack manifest format is not 1"));
    }
    let version = manifest
        .get("version")
        .and_then(Value::as_u64)
        .ok_or(bad("broker pack manifest has no version"))?;
    let entry = manifest
        .get("pack")
        .and_then(Value::as_object)
        .ok_or(bad("broker pack manifest has no pack entry"))?;
    if !manifest_pack_name_ok(entry.get("file").and_then(Value::as_str).unwrap_or("")) {
        return Err(bad("broker pack manifest names an unexpected file"));
    }
    let (Some(size), Some(sha)) = (
        entry.get("size").and_then(Value::as_u64),
        entry.get("sha256").and_then(Value::as_str),
    ) else {
        return Err(bad("broker pack manifest pack entry is incomplete"));
    };
    if pack.len() as u64 != size || HEXLOWER.encode(digest(&SHA256, pack).as_ref()) != sha {
        return Err(Error::Integrity(IntegrityError::ManifestItemMismatch));
    }
    let parsed = parse(pack)?;
    if parsed.version != version {
        return Err(bad("broker pack version differs from its manifest"));
    }
    Ok(parsed)
}

/// The brokers of `region`, people-search first, then marketing, risk, other, then by name.
pub fn for_region(pack: &BrokerPack, region: Region) -> Vec<&Broker> {
    let mut out: Vec<&Broker> = pack
        .brokers
        .iter()
        .filter(|b| b.regions.contains(&region))
        .collect();
    out.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    out
}
