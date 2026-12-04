//! The request tracker (spec 6.3): every privacy request the person made, by hand (mode A) or
//! through the managed service (mode B), with its status. Kept as versioned JSON in one hidden
//! item of the vault (`repo::privacy`), so it is sealed and synced like any item.

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::{Error, Result};

pub const TRACKER_VERSION: u32 = 1;
/// Most requests kept; the oldest closed ones go first past it.
pub const MAX_REQUESTS: usize = 1000;
/// Largest encoded tracker.
pub const MAX_TRACKER_BYTES: usize = 512 * 1024;
const MAX_TEXT_CHARS: usize = 1000;
const MAX_SHORT_CHARS: usize = 254;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Draft,
    Sent,
    Acknowledged,
    NeedsConfirmation,
    Completed,
    Refused,
    Closed,
}

impl Status {
    /// Still waiting on the organisation or the person.
    pub fn is_open(self) -> bool {
        matches!(
            self,
            Status::Draft | Status::Sent | Status::Acknowledged | Status::NeedsConfirmation
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Email,
    WebForm,
    Mail,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Sent by the person from their own mail app.
    #[serde(rename = "self")]
    SelfSent,
    /// Sent by the managed service under a mandate.
    Managed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyRequest {
    /// 32 lowercase hex characters, chosen by the app.
    pub id: String,
    /// Catalog id of the broker, or `site:<domain>` for a request to a site of the vault.
    pub target_id: String,
    pub target_name: String,
    /// `deadlines::Law::id`.
    pub law: String,
    pub channel: Channel,
    /// Address or form URL the request went to (empty for DROP).
    #[serde(default)]
    pub to: String,
    /// `letters::Template::id`, empty for a request the app did not write.
    #[serde(default)]
    pub template: String,
    pub mode: Mode,
    /// Unix seconds; `None` while a draft.
    #[serde(default)]
    pub sent_at: Option<i64>,
    pub status: Status,
    /// Unix seconds of the last status change.
    pub status_at: i64,
    #[serde(default)]
    pub follow_ups: u32,
    /// Managed service request id, when `mode` is managed.
    #[serde(default)]
    pub managed_ref: Option<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tracker {
    pub version: u32,
    pub requests: Vec<PrivacyRequest>,
}

fn invalid(field: &str, reason: &'static str) -> Error {
    Error::Validation(ValidationError {
        field: field.to_owned(),
        reason,
    })
}

fn short(s: &str, field: &str) -> Result<()> {
    if s.chars().count() > MAX_SHORT_CHARS || s.chars().any(char::is_control) {
        return Err(invalid(field, "is too long or has control characters"));
    }
    Ok(())
}

impl PrivacyRequest {
    /// Refuses a malformed id, overlong text, an unknown law or template, a sent request
    /// without a date.
    pub fn validated(self) -> Result<PrivacyRequest> {
        if self.id.len() != 32 || !self.id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("id", "is not 32 hex characters"));
        }
        if self.target_id.is_empty() || self.target_name.trim().is_empty() {
            return Err(invalid("target", "is required"));
        }
        short(&self.target_id, "target_id")?;
        short(&self.target_name, "target_name")?;
        if self.to.len() > 2048 {
            return Err(invalid("to", "is too long"));
        }
        if super::deadlines::Law::from_id(&self.law).is_none() {
            return Err(invalid("law", "is unknown"));
        }
        if !self.template.is_empty() && super::letters::Template::from_id(&self.template).is_none()
        {
            return Err(invalid("template", "is unknown"));
        }
        if self.status != Status::Draft && self.sent_at.is_none() {
            return Err(invalid("sent_at", "is required once sent"));
        }
        if self.note.chars().count() > MAX_TEXT_CHARS {
            return Err(invalid("note", "is too long"));
        }
        Ok(PrivacyRequest {
            id: self.id.to_ascii_lowercase(),
            ..self
        })
    }
}

impl Tracker {
    /// The tracker of stored JSON; an empty one for empty input, a refusal for a newer version
    /// (never overwritten by this build).
    pub fn decode(json: &str) -> Result<Tracker> {
        if json.trim().is_empty() {
            return Ok(Tracker {
                version: TRACKER_VERSION,
                requests: Vec::new(),
            });
        }
        let t: Tracker =
            serde_json::from_str(json).map_err(|_| Error::InvalidFormat("privacy tracker"))?;
        if t.version > TRACKER_VERSION {
            return Err(Error::InvalidFormat("privacy tracker is newer"));
        }
        Ok(t)
    }

    pub fn encode(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|_| Error::InvalidFormat("privacy tracker"))
    }

    /// Adds or replaces the request with the same id, newest status first, then trims to the
    /// caps (oldest closed requests first, then the oldest).
    pub fn upsert(&mut self, req: PrivacyRequest) -> Result<()> {
        let req = req.validated()?;
        self.version = TRACKER_VERSION;
        self.requests.retain(|r| r.id != req.id);
        self.requests.push(req);
        self.settle();
        while self.requests.len() > 1
            && (self.requests.len() > MAX_REQUESTS || self.encode()?.len() > MAX_TRACKER_BYTES)
        {
            let victim = self
                .requests
                .iter()
                .rposition(|r| !r.status.is_open())
                .unwrap_or(self.requests.len() - 1);
            self.requests.remove(victim);
        }
        Ok(())
    }

    /// Removes a request; `false` when there was none.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.requests.len();
        self.requests.retain(|r| r.id != id);
        before != self.requests.len()
    }

    fn settle(&mut self) {
        self.requests
            .sort_by(|a, b| b.status_at.cmp(&a.status_at).then_with(|| a.id.cmp(&b.id)));
    }
}
