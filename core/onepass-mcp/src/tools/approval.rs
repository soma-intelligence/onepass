//! `request_approval` (agent action approval spec 2026-11-29): the owner's
//! approval of an action outside the vault (`git push`, a deployment, a
//! migration), on the Mac panel or the phone, with a confirmation code and
//! a strong gesture. No vault scope and no grant: every call asks, and an
//! approval is good for this one answer.
//!
//! The audit line never holds the action's text, which may carry a token:
//! its first word (the program) as `field` and a SHA-256 fingerprint of the
//! whole text as `destination`.

use serde_json::{Map, Value, json};

use super::{Call, CallResult, McpTools};
use crate::port::VaultPort;
use crate::protocol::ClientInfo;
use onepass_guard::{EXTERNAL_ACTION, sanitize_for_display};

/// Longest action text, in characters.
pub(crate) const MAX_ACTION: u64 = 200;
/// Most detail lines.
pub(crate) const MAX_DETAILS: u64 = 12;
/// Longest detail label and value, and the reason, in characters.
pub(crate) const MAX_LABEL: u64 = 64;
pub(crate) const MAX_VALUE: u64 = 200;
/// Longest program name kept in the audit log.
const MAX_PROGRAM: usize = 32;

/// The first word of `action` when it is a plain program name (at most 32
/// of `[A-Za-z0-9._-]`), else `?`.
pub(crate) fn program_of(action: &str) -> String {
    let word = action.split_whitespace().next().unwrap_or("");
    let ok = !word.is_empty()
        && word.len() <= MAX_PROGRAM
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok { word.to_owned() } else { "?".to_owned() }
}

/// `sha256:` and the first 16 hex digits of the SHA-256 of `action`.
pub(crate) fn fingerprint_of(action: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, action.as_bytes());
    let hex: String = d.as_ref()[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

impl<P: VaultPort> McpTools<P> {
    pub(super) fn request_approval(
        &mut self,
        client: &ClientInfo,
        args: &Map<String, Value>,
        call: &mut Call<'_>,
    ) -> CallResult {
        let action = args.get("action").and_then(Value::as_str).unwrap_or("");
        call.action = Some(EXTERNAL_ACTION);
        call.field = Some(program_of(action));
        call.destination = Some(fingerprint_of(action));
        let mut details = vec![("action".to_owned(), sanitize_for_display(action))];
        for d in args
            .get("details")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("");
            details.push((
                sanitize_for_display(s("label")),
                sanitize_for_display(s("value")),
            ));
        }
        if let Some(reason) = args.get("reason").and_then(Value::as_str) {
            details.push(("reason".to_owned(), sanitize_for_display(reason)));
        }
        // Rate limits, audit check, the race; never remembered.
        self.approve(
            client,
            EXTERNAL_ACTION,
            details,
            Vec::new(),
            false,
            None,
            None,
            call,
        )?;
        // A Mac answer needs Touch ID or the session password; a phone
        // answer already carried Face ID.
        let on = call.approved_on.clone();
        self.strong_auth_for(EXTERNAL_ACTION, "external action", on.as_deref())?;
        Ok(json!({
            "approved": true,
            "approved_on": on.unwrap_or_else(|| "mac".to_owned()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_audit_keeps_the_program_and_a_fingerprint_only() {
        assert_eq!(program_of("git push origin main"), "git");
        assert_eq!(program_of("  vercel --prod"), "vercel");
        assert_eq!(program_of("TOKEN=abc deploy"), "?");
        assert_eq!(program_of(""), "?");
        assert_eq!(program_of(&"a".repeat(33)), "?");
        let f = fingerprint_of("git push origin main");
        assert!(f.starts_with("sha256:") && f.len() == 7 + 16, "{f}");
        assert_ne!(f, fingerprint_of("git push origin main --force"));
    }
}
