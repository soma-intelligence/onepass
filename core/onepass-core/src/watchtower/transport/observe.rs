//! What the device saw on one site (spec 3.6), and which sites it probes
//! (spec 3.2). The caller builds an [`Observation`] from the bytes of
//! [`super::wire`] and its own TLS connection, then hands the JSON to the
//! core.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::wire::{Group, Parsed};
use crate::model::{Item, ItemType};
use crate::watchtower::host::{host_of, is_local_host, is_private_host, scheme_of};

/// Key exchange seen on a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Kex {
    /// A hybrid ML-KEM group: post-quantum.
    Pq { group: String },
    /// A classic group, or `"tls1.2"` when the server stays on TLS 1.2.
    Classic { group: String },
    /// No usable answer (timeout, alert, malformed reply, refused).
    Unknown { reason: String },
}

impl Kex {
    pub fn is_known(&self) -> bool {
        !matches!(self, Kex::Unknown { .. })
    }
}

/// Key of the site's leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertKey {
    Rsa { bits: u32 },
    Ec { bits: u32 },
    Ed25519,
}

impl CertKey {
    /// `"RSA 2048"`, `"EC 256"`, `"Ed25519"`.
    pub fn label(&self) -> String {
        match self {
            CertKey::Rsa { bits } => format!("RSA {bits}"),
            CertKey::Ec { bits } => format!("EC {bits}"),
            CertKey::Ed25519 => "Ed25519".to_owned(),
        }
    }
}

/// `Strict-Transport-Security` of the site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hsts {
    pub max_age: u64,
    pub include_subdomains: bool,
}

/// One probe of one site. Holds no secret: host, dates and protocol facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub host: String,
    pub port: u16,
    /// Unix seconds.
    pub observed_at: i64,
    /// `"1.3"`, `"1.2"`... from the device's own TLS connection.
    pub tls_version: Option<String>,
    pub kex: Kex,
    pub cert_key: Option<CertKey>,
    pub hsts: Option<Hsts>,
}

/// The key exchange verdict of a parsed reply.
pub fn kex_of(parsed: &Parsed) -> Kex {
    match parsed {
        Parsed::Hello(info) => match info.group {
            Some(g @ Group::Hybrid(_)) => Kex::Pq {
                group: g.name().into_owned(),
            },
            Some(g @ Group::Classic(_)) => Kex::Classic {
                group: g.name().into_owned(),
            },
            None => Kex::Classic {
                group: "tls1.2".to_owned(),
            },
        },
        Parsed::Alert { description, .. } => Kex::Unknown {
            reason: format!("alert:{description}"),
        },
        Parsed::Malformed => Kex::Unknown {
            reason: "malformed".to_owned(),
        },
        Parsed::Incomplete => Kex::Unknown {
            reason: "incomplete".to_owned(),
        },
    }
}

/// Port of `url` when it names one, else 443.
fn port_of(url: &str) -> u16 {
    let s = url.trim();
    let rest = scheme_of(s)
        .and_then(|sc| s.get(sc.len() + 3..))
        .unwrap_or(s);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..end).unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let after_host = match host_port.find(']') {
        Some(i) => host_port.get(i + 1..).unwrap_or(""),
        None => host_port,
    };
    after_host
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(443)
}

/// True for a host the probe never contacts (spec 3.2).
pub fn skipped_host(host: &str) -> bool {
    host.starts_with('[')
        || host.parse::<std::net::Ipv4Addr>().is_ok()
        || is_local_host(host)
        || is_private_host(host)
        || host.ends_with(".test")
        || !host.is_ascii()
}

/// The `(host, port)` pairs the probe contacts for `items`: every URL of
/// every Login, `http` and `https` only, sorted and deduplicated.
pub fn probe_targets(items: &[&Item]) -> Vec<(String, u16)> {
    let mut out = BTreeSet::new();
    for item in items {
        if item.item_type != ItemType::Login {
            continue;
        }
        for u in &item.urls {
            let ok_scheme = match scheme_of(&u.url) {
                Some(s) => s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("http"),
                None => true,
            };
            if !ok_scheme {
                continue;
            }
            let Some(host) = host_of(&u.url) else {
                continue;
            };
            if skipped_host(&host) {
                continue;
            }
            let port = if scheme_of(&u.url).is_some_and(|s| s.eq_ignore_ascii_case("http")) {
                443
            } else {
                port_of(&u.url)
            };
            out.insert((host, port));
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Id;
    use crate::model::ItemUrl;
    use crate::model::MatchRule;
    use crate::model::new_item;
    use crate::watchtower::transport::wire::{ServerHelloInfo, TlsVersion};

    fn login(urls: &[&str]) -> Item {
        let mut item = new_item(ItemType::Login, Id::new(), "x");
        item.urls = urls
            .iter()
            .map(|u| ItemUrl {
                label: String::new(),
                url: (*u).to_owned(),
                rule: MatchRule::Domain,
                primary: false,
            })
            .collect();
        item
    }

    #[test]
    fn kex_mapping() {
        let hello = |group| {
            Parsed::Hello(ServerHelloInfo {
                version: TlsVersion::Tls13,
                group,
                retry: false,
            })
        };
        assert_eq!(
            kex_of(&hello(Some(Group::from_code(0x11EC)))),
            Kex::Pq {
                group: "X25519MLKEM768".into()
            }
        );
        assert_eq!(
            kex_of(&hello(Some(Group::from_code(0x001D)))),
            Kex::Classic {
                group: "x25519".into()
            }
        );
        assert_eq!(
            kex_of(&hello(None)),
            Kex::Classic {
                group: "tls1.2".into()
            }
        );
        assert_eq!(
            kex_of(&Parsed::Alert {
                level: 2,
                description: 40
            }),
            Kex::Unknown {
                reason: "alert:40".into()
            }
        );
        assert!(!kex_of(&Parsed::Malformed).is_known());
        assert!(!kex_of(&Parsed::Incomplete).is_known());
    }

    #[test]
    fn observation_json_roundtrip() {
        let json = r#"{"host":"bank.fr","port":443,"observed_at":1764892800,"tls_version":"1.3","kex":{"state":"pq","group":"X25519MLKEM768"},"cert_key":{"kind":"ec","bits":256},"hsts":{"max_age":31536000,"include_subdomains":true}}"#;
        let obs: Observation = serde_json::from_str(json).unwrap();
        assert_eq!(
            obs,
            Observation {
                host: "bank.fr".into(),
                port: 443,
                observed_at: 1_764_892_800,
                tls_version: Some("1.3".into()),
                kex: Kex::Pq {
                    group: "X25519MLKEM768".into()
                },
                cert_key: Some(CertKey::Ec { bits: 256 }),
                hsts: Some(Hsts {
                    max_age: 31_536_000,
                    include_subdomains: true
                }),
            }
        );
        assert_eq!(serde_json::to_string(&obs).unwrap(), json);
        assert_eq!(CertKey::Rsa { bits: 2048 }.label(), "RSA 2048");
    }

    #[test]
    fn targets_dedupe_and_skip_local() {
        let a = login(&[
            "https://a.com/x",
            "https://a.com/y",
            "http://b.com",
            "https://c.com:8443/login",
            "https://192.168.1.1",
            "https://nas.local",
            "https://x.test",
            "ftp://d.com",
            "https://[::1]/",
            "https://router",
        ]);
        let mut note = new_item(ItemType::SecureNote, Id::new(), "n");
        note.urls = login(&["https://e.com"]).urls;
        assert_eq!(
            probe_targets(&[&a, &note]),
            vec![
                ("a.com".to_owned(), 443),
                ("b.com".to_owned(), 443),
                ("c.com".to_owned(), 8443),
            ]
        );
    }
}
