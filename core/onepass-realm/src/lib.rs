//! Guarded Kit realm server.
//!
//! - [`store`]: the encrypted, hash-chained journal behind the realm's
//!   state, and the [`anchor`] that detects a rolled back disk (R1).
//! - [`server`]: a small HTTP/1.1 front over `Realm::handle`, with TLS 1.3
//!   terminated in the TEE, bounded workers and a registration quota.
//! - [`config`]: environment configuration and the realm master secret.
//!
//! The protocol itself (OPRF, counters, erase at the limit) is the core's
//! `guarded_kit::realm`; nothing here re-implements it.

pub mod anchor;
pub mod config;
pub mod logging;
pub mod server;
pub mod store;
