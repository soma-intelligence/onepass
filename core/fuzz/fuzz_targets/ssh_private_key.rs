#![no_main]

use libfuzzer_sys::fuzz_target;
use onepass_ssh_agent::keys::AgentKey;

/// Standard base64 with padding (no dependency for one line of armor).
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Appends an SSH `string`.
fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

// Private key fields read from the vault go through `AgentKey::from_private_text`.
// The input becomes the private section (after the two check integers) of an
// unencrypted openssh-key-v1 file, so the per-algorithm field parsers,
// composite post-quantum keys included, see arbitrary bytes. The input with
// a leading length also stands as the public key of the container. No input
// may panic.
fuzz_target!(|data: &[u8]| {
    let mut section = vec![0, 0, 0, 7, 0, 0, 0, 7];
    section.extend_from_slice(data);
    let mut pad = 1u8;
    while section.len() % 8 != 0 {
        section.push(pad);
        pad += 1;
    }
    let mut bin = b"openssh-key-v1\0".to_vec();
    string(&mut bin, b"none");
    string(&mut bin, b"none");
    string(&mut bin, b"");
    bin.extend_from_slice(&1u32.to_be_bytes());
    string(&mut bin, data);
    string(&mut bin, &section);
    let text = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        base64(&bin)
    );
    if let Ok(key) = AgentKey::from_private_text(&text, None) {
        let _ = key.sign(b"fuzz", 0);
    }
});
