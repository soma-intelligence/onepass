//! Transport encryption of the vault's sites (check 18, spec
//! 2026-12-04-pq-transport-and-change-for-me-design.md, Part A).

pub mod category;
pub mod findings;
pub mod history;
pub mod observe;
pub mod wire;

pub use wire::{
    Group, Parsed, ServerHelloInfo, TlsVersion, client_hello, client_hello_classic,
    parse_server_hello,
};
