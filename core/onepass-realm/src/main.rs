//! `onepass-realm`: run a Guarded Kit realm, or provision one.
//!
//! - `onepass-realm serve` (default): configuration from the environment
//!   (see `config.rs`).
//! - `onepass-realm init-secret <path>`: write a new 32-byte master secret
//!   (refuses to overwrite). For the provisioning step only.
//! - `onepass-realm info`: print the response key to pin, from the secret.

use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;
use std::sync::Arc;

use data_encoding::HEXLOWER;
use onepass_core::crypto::fill_random;
use onepass_realm::config::{Config, RESPONSE_KEY_INFO, STATE_KEY_INFO, derive32, read_master};
use onepass_realm::logging;
use onepass_realm::server::{Shared, start, tls_config};
use onepass_realm::store::DurableStore;
use serde_json::json;

fn fail(m: impl std::fmt::Display) -> ExitCode {
    logging::error("realm_failed", &[("reason", m.to_string().into())]);
    ExitCode::FAILURE
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("init-secret") => {
            let Some(path) = args.get(1) else {
                return fail("usage: onepass-realm init-secret <path>");
            };
            let mut s = [0u8; 32];
            if fill_random(&mut s).is_err() {
                return fail("random");
            }
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(path);
            match f.and_then(|mut f| f.write_all(&s)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(e),
            }
        }
        Some("info") => {
            let cfg = match Config::from_lookup(&|k| match k {
                "REALM_INSECURE_HTTP" => Some("1".into()),
                "REALM_ANCHOR" => Some("file:/unused".into()),
                "REALM_DATA_DIR" => Some("/unused".into()),
                other => env(other),
            }) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let master = match read_master(&cfg.secret_file) {
                Ok(m) => m,
                Err(e) => return fail(e),
            };
            let seed = derive32(&master, RESPONSE_KEY_INFO);
            let realm = onepass_core::guarded_kit::realm::Realm::new(
                *seed,
                cfg.limit,
                onepass_core::guarded_kit::realm::MemoryRealmStore::default(),
            );
            match realm.response_key() {
                Ok(k) => {
                    println!(
                        "{}",
                        json!({"realm_id": HEXLOWER.encode(&cfg.realm_id), "response_key": HEXLOWER.encode(&k)})
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        None | Some("serve") => serve(),
        Some(other) => fail(format!("unknown command {other}")),
    }
}

fn serve() -> ExitCode {
    let cfg = match Config::from_lookup(&env) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let master = match read_master(&cfg.secret_file) {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    let seed = derive32(&master, RESPONSE_KEY_INFO);
    let state_key = derive32(&master, STATE_KEY_INFO);
    drop(master);
    let anchor = match cfg.open_anchor() {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let store = match DurableStore::open(&cfg.data_dir, &state_key, anchor) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let records = store.len() as u64;
    let generation = store.generation();
    let shared = match Shared::new(cfg.realm_id, *seed, cfg.limit, cfg.max_records, store) {
        Ok(s) => Arc::new(s),
        Err(e) => return fail(e),
    };
    let tls = match &cfg.tls {
        Some(t) => match tls_config(&t.cert, &t.key) {
            Ok(c) => Some(c),
            Err(e) => return fail(e),
        },
        None => None,
    };
    let listener = match TcpListener::bind(&cfg.listen) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let server = match start(listener, shared, tls.clone(), cfg.workers) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    logging::info(
        "realm_started",
        &[
            ("listen", server.local_addr().to_string().into()),
            ("tls", tls.is_some().into()),
            ("records", records.into()),
            ("generation", generation.into()),
            ("limit", cfg.limit.into()),
        ],
    );
    // Run until the process is stopped; the platform restarts it.
    loop {
        std::thread::park();
    }
}
