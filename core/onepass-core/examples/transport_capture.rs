//! Records the first answer of a server to the transport probe's
//! ClientHello, as a test fixture. Network only here, never in the tests.
//!
//! `cargo run -p onepass-core --example transport_capture -- <host> [out.bin] [--classic]`

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use onepass_core::watchtower::transport::observe::kex_of;
use onepass_core::watchtower::transport::{
    Parsed, client_hello, client_hello_classic, parse_server_hello,
};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(host) = args.next() else {
        eprintln!("usage: transport_capture <host> [out.bin]");
        std::process::exit(2);
    };
    let out = args.next();
    let classic = args.next().as_deref() == Some("--classic");
    let hello = if classic {
        client_hello_classic(&host)
    } else {
        client_hello(&host)
    }
    .expect("client hello");
    let mut s = TcpStream::connect((host.as_str(), 443)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(&hello).expect("send");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let parsed = loop {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break parse_server_hello(&buf),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        let p = parse_server_hello(&buf);
        if p != Parsed::Incomplete || buf.len() >= 16 * 1024 {
            break p;
        }
    };
    println!(
        "{host}: {parsed:?} -> {:?} ({} bytes)",
        kex_of(&parsed),
        buf.len()
    );
    if let Some(path) = out {
        std::fs::write(path, &buf).expect("write");
    }
}
