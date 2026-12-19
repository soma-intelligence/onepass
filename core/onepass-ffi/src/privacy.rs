//! The privacy suite for the apps (spec `2026-12-04-privacy-suite-design.md`, card OP-19):
//! the vault's addresses, signed calls to the privacy service and its breach answers, the
//! broker catalog, letters and legal deadlines, the request tracker, the managed mandate and
//! the over-sharing view. No network here: VaultKit sends what these functions prepare.

use onepass_core::crypto::random_array;
use onepass_core::fill_plan::context::FieldRole;
use onepass_core::privacy::breaches::{self, CheckAnswer, Severity};
use onepass_core::privacy::brokers::{self, Category, Method, Region};
use onepass_core::privacy::deadlines::{self, Law};
use onepass_core::privacy::emails;
use onepass_core::privacy::key::{mandate_message, seal_to};
use onepass_core::privacy::letters::{self, LetterInput, Template};
use onepass_core::privacy::oversharing::{self, Sensitivity};
use onepass_core::privacy::requests::{Channel, Mode, PrivacyRequest, Status, Tracker};
use onepass_core::{Error, IntegrityError};
use time::{Date, Month, OffsetDateTime};

use crate::convert::{from_ts, id_hex, parse_id};
use crate::error::{OnePassError, invalid};
use crate::session::{Repo, Session};

// ------------------------------------------------------------------- records

/// One distinct address of the vault, for the breach check picker.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiVaultEmail {
    pub address: String,
    pub items: u32,
    /// A "Sign in with" relay address (Hide My Email and the like).
    pub relay: bool,
}

/// The headers of one signed call to the privacy service.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacySignedRequest {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
    /// `Privacy-Key` header.
    pub privacy_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBreachSeverity {
    Low,
    Medium,
    High,
}

/// One breach as the app shows it (data from Have I Been Pwned, to be credited).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBreachFinding {
    pub name: String,
    pub title: String,
    pub domain: String,
    pub breach_date: String,
    pub added_date: String,
    pub pwn_count: u64,
    pub data_classes: Vec<String>,
    pub is_verified: bool,
    pub is_spam_list: bool,
    pub is_fabricated: bool,
    /// Plain text, at most 1,000 characters.
    pub description: String,
    pub severity: FfiBreachSeverity,
    pub change_password: bool,
    /// Live Logins of the breached site.
    pub items: Vec<FfiPrivacyItemRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacyItemRef {
    pub vault_id: String,
    pub item_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBreachCheck {
    Checked {
        checked_at: i64,
        findings: Vec<FfiBreachFinding>,
    },
    /// Ask again after `retry_after` seconds.
    Pending { retry_after: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBrokerRegion {
    Us,
    Eu,
    Uk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBrokerCategory {
    PeopleSearch,
    Marketing,
    Risk,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBrokerMethod {
    Email,
    WebForm,
    EmailAndForm,
    Mail,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiBroker {
    pub id: String,
    pub name: String,
    pub domain: Option<String>,
    pub category: FfiBrokerCategory,
    pub method: FfiBrokerMethod,
    pub email: Option<String>,
    pub url: Option<String>,
    pub laws: Vec<String>,
    /// Registered in California: one DROP request reaches it.
    pub drop: bool,
    /// The email is the registrant's declared contact, not a confirmed deletion channel.
    pub email_is_registry_contact: bool,
    pub requires_id: bool,
    pub captcha: bool,
}

/// What the person fills in a letter. Dates are `YYYY-MM-DD`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLetterInput {
    pub full_name: String,
    pub email: String,
    pub identifiers: Vec<String>,
    pub contact: String,
    pub date: String,
    pub authority: String,
    pub first_sent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLetter {
    pub subject: String,
    pub body: String,
}

/// A legal deadline: `kind` is `opt_out_due`, `reply_due` or `outer_limit`, `due` a
/// `YYYY-MM-DD` date.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacyDeadline {
    pub kind: String,
    pub due: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPrivacyStatus {
    Draft,
    Sent,
    Acknowledged,
    NeedsConfirmation,
    Completed,
    Refused,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPrivacyChannel {
    Email,
    WebForm,
    Mail,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPrivacyMode {
    SelfSent,
    Managed,
}

/// One tracked request. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPrivacyRequest {
    /// 32 lowercase hex characters, chosen by the app.
    pub id: String,
    pub target_id: String,
    pub target_name: String,
    /// `gdpr`, `ccpa`, `us_state` or `iowa`.
    pub law: String,
    pub channel: FfiPrivacyChannel,
    pub to: String,
    pub template: String,
    pub mode: FfiPrivacyMode,
    pub sent_at: Option<i64>,
    pub status: FfiPrivacyStatus,
    pub status_at: i64,
    pub follow_ups: u32,
    pub managed_ref: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSharedSensitivity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSharedRole {
    /// The fill role (`given_name`, `passport_number`...).
    pub role: String,
    pub sensitivity: FfiSharedSensitivity,
    /// High, not needed by the fills there, not dismissed.
    pub flagged: bool,
}

/// A site with an account that received personal data.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSharedSite {
    pub site: String,
    pub roles: Vec<FfiSharedRole>,
    pub filled_by: Vec<String>,
    pub accounts: Vec<FfiPrivacyItemRef>,
    pub last_at: i64,
    pub flagged: u32,
}

// ---------------------------------------------------------------- conversions

fn parse_date(s: &str, what: &str) -> Result<Date, OnePassError> {
    let parts: Vec<&str> = s.split('-').collect();
    let ok = parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()));
    if !ok {
        return Err(invalid(what));
    }
    let n = |p: &str| p.parse::<u16>().map_err(|_| invalid(what));
    let month = Month::try_from(u8::try_from(n(parts[1])?).map_err(|_| invalid(what))?)
        .map_err(|_| invalid(what))?;
    let day = u8::try_from(n(parts[2])?).map_err(|_| invalid(what))?;
    Date::from_calendar_date(i32::from(n(parts[0])?), month, day).map_err(|_| invalid(what))
}

fn date_text(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

fn item_ref((vault, item): (onepass_core::Id, onepass_core::Id)) -> FfiPrivacyItemRef {
    FfiPrivacyItemRef {
        vault_id: id_hex(vault),
        item_id: id_hex(item),
    }
}

fn severity(s: Severity) -> FfiBreachSeverity {
    match s {
        Severity::Low => FfiBreachSeverity::Low,
        Severity::Medium => FfiBreachSeverity::Medium,
        Severity::High => FfiBreachSeverity::High,
    }
}

fn region(r: FfiBrokerRegion) -> Region {
    match r {
        FfiBrokerRegion::Us => Region::Us,
        FfiBrokerRegion::Eu => Region::Eu,
        FfiBrokerRegion::Uk => Region::Uk,
    }
}

fn broker(b: &brokers::Broker) -> FfiBroker {
    FfiBroker {
        id: b.id.clone(),
        name: b.name.clone(),
        domain: b.domain.clone(),
        category: match b.category {
            Category::PeopleSearch => FfiBrokerCategory::PeopleSearch,
            Category::Marketing => FfiBrokerCategory::Marketing,
            Category::Risk => FfiBrokerCategory::Risk,
            Category::Other => FfiBrokerCategory::Other,
        },
        method: match b.method {
            Method::Email => FfiBrokerMethod::Email,
            Method::WebForm => FfiBrokerMethod::WebForm,
            Method::EmailAndForm => FfiBrokerMethod::EmailAndForm,
            Method::Mail => FfiBrokerMethod::Mail,
        },
        email: b.email.clone(),
        url: b.url.clone(),
        laws: b.laws.clone(),
        drop: b.drop,
        email_is_registry_contact: b.email_is_registry_contact,
        requires_id: b.requires_id,
        captcha: b.captcha,
    }
}

fn status_to_ffi(s: Status) -> FfiPrivacyStatus {
    match s {
        Status::Draft => FfiPrivacyStatus::Draft,
        Status::Sent => FfiPrivacyStatus::Sent,
        Status::Acknowledged => FfiPrivacyStatus::Acknowledged,
        Status::NeedsConfirmation => FfiPrivacyStatus::NeedsConfirmation,
        Status::Completed => FfiPrivacyStatus::Completed,
        Status::Refused => FfiPrivacyStatus::Refused,
        Status::Closed => FfiPrivacyStatus::Closed,
    }
}

fn status_to_core(s: FfiPrivacyStatus) -> Status {
    match s {
        FfiPrivacyStatus::Draft => Status::Draft,
        FfiPrivacyStatus::Sent => Status::Sent,
        FfiPrivacyStatus::Acknowledged => Status::Acknowledged,
        FfiPrivacyStatus::NeedsConfirmation => Status::NeedsConfirmation,
        FfiPrivacyStatus::Completed => Status::Completed,
        FfiPrivacyStatus::Refused => Status::Refused,
        FfiPrivacyStatus::Closed => Status::Closed,
    }
}

fn request_to_ffi(r: PrivacyRequest) -> FfiPrivacyRequest {
    FfiPrivacyRequest {
        id: r.id,
        target_id: r.target_id,
        target_name: r.target_name,
        law: r.law,
        channel: match r.channel {
            Channel::Email => FfiPrivacyChannel::Email,
            Channel::WebForm => FfiPrivacyChannel::WebForm,
            Channel::Mail => FfiPrivacyChannel::Mail,
            Channel::Drop => FfiPrivacyChannel::Drop,
        },
        to: r.to,
        template: r.template,
        mode: match r.mode {
            Mode::SelfSent => FfiPrivacyMode::SelfSent,
            Mode::Managed => FfiPrivacyMode::Managed,
        },
        sent_at: r.sent_at,
        status: status_to_ffi(r.status),
        status_at: r.status_at,
        follow_ups: r.follow_ups,
        managed_ref: r.managed_ref,
        note: r.note,
    }
}

fn request_to_core(r: FfiPrivacyRequest) -> PrivacyRequest {
    PrivacyRequest {
        id: r.id,
        target_id: r.target_id,
        target_name: r.target_name,
        law: r.law,
        channel: match r.channel {
            FfiPrivacyChannel::Email => Channel::Email,
            FfiPrivacyChannel::WebForm => Channel::WebForm,
            FfiPrivacyChannel::Mail => Channel::Mail,
            FfiPrivacyChannel::Drop => Channel::Drop,
        },
        to: r.to,
        template: r.template,
        mode: match r.mode {
            FfiPrivacyMode::SelfSent => Mode::SelfSent,
            FfiPrivacyMode::Managed => Mode::Managed,
        },
        sent_at: r.sent_at,
        status: status_to_core(r.status),
        status_at: r.status_at,
        follow_ups: r.follow_ups,
        managed_ref: r.managed_ref,
        note: r.note,
    }
}

fn tracker_to_ffi(t: Tracker) -> Vec<FfiPrivacyRequest> {
    t.requests.into_iter().map(request_to_ffi).collect()
}

fn sensitivity(s: Sensitivity) -> FfiSharedSensitivity {
    match s {
        Sensitivity::Low => FfiSharedSensitivity::Low,
        Sensitivity::Medium => FfiSharedSensitivity::Medium,
        Sensitivity::High => FfiSharedSensitivity::High,
    }
}

fn role_of(name: &str) -> Result<FieldRole, OnePassError> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).map_err(|_| invalid("role"))
}

fn live_items(repo: &mut Repo) -> Result<Vec<onepass_core::model::Item>, OnePassError> {
    let mut out = Vec::new();
    for vault in repo.vaults()? {
        if let Ok(mut v) = repo.items(&vault) {
            out.append(&mut v);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------- free functions

/// Verifies a downloaded broker pack against its manifest, signature and 2624-byte hybrid
/// ML-DSA-87 + Ed25519 `public_key`; returns its version. A bad signature, size or hash is
/// `Integrity { kind: "broker_pack" }`, a malformed pack `InvalidInput { what: "broker_pack" }`.
#[uniffi::export]
pub fn verify_broker_pack(
    manifest: Vec<u8>,
    signature: Vec<u8>,
    pack: Vec<u8>,
    public_key: Vec<u8>,
) -> Result<u64, OnePassError> {
    match brokers::verify_signed(&manifest, &signature, &pack, &public_key) {
        Ok(p) => Ok(p.version),
        Err(Error::Integrity(IntegrityError::Signature | IntegrityError::ManifestItemMismatch)) => {
            Err(OnePassError::Integrity {
                kind: "broker_pack".to_owned(),
            })
        }
        Err(_) => Err(invalid("broker_pack")),
    }
}

/// The brokers of a verified (or bundled) pack for `region`: people-search first, then
/// marketing, risk, other, then by name.
#[uniffi::export]
pub fn broker_pack_brokers(
    pack: Vec<u8>,
    region: FfiBrokerRegion,
) -> Result<Vec<FfiBroker>, OnePassError> {
    let parsed = brokers::parse(&pack).map_err(|_| invalid("broker_pack"))?;
    Ok(brokers::for_region(&parsed, self::region(region))
        .into_iter()
        .map(broker)
        .collect())
}

/// Version of a broker pack (bundled or cached).
#[uniffi::export]
pub fn broker_pack_version(pack: Vec<u8>) -> Result<u64, OnePassError> {
    brokers::parse(&pack)
        .map(|p| p.version)
        .map_err(|_| invalid("broker_pack"))
}

/// Renders a letter (`gdpr_fr`, `gdpr_en`, `ccpa_en`, `ccpa_fr`, `followup_gdpr_fr`,
/// `followup_gdpr_en`, `followup_ccpa_en`).
#[uniffi::export]
pub fn privacy_render_letter(
    template: String,
    input: FfiLetterInput,
) -> Result<FfiLetter, OnePassError> {
    let t = Template::from_id(&template).ok_or_else(|| invalid("template"))?;
    let first_sent = match input.first_sent.as_deref() {
        Some(s) => Some(parse_date(s, "first_sent")?),
        None => None,
    };
    let core = LetterInput {
        full_name: input.full_name,
        email: input.email,
        identifiers: input.identifiers,
        contact: input.contact,
        date: parse_date(&input.date, "date")?,
        authority: input.authority,
        first_sent,
    };
    let l = letters::render(t, &core)?;
    Ok(FfiLetter {
        subject: l.subject,
        body: l.body,
    })
}

/// The follow-up template of a first letter's template.
#[uniffi::export]
pub fn privacy_followup_template(template: String) -> Result<String, OnePassError> {
    Template::from_id(&template)
        .map(|t| t.followup_of().id().to_owned())
        .ok_or_else(|| invalid("template"))
}

/// A `mailto:` URL for a letter; `None` when `to` is not an address.
#[uniffi::export]
pub fn privacy_mailto(to: String, letter: FfiLetter) -> Option<String> {
    letters::mailto(
        &to,
        &letters::Letter {
            subject: letter.subject,
            body: letter.body,
        },
    )
}

/// The legal deadlines of a request sent on `sent` (`YYYY-MM-DD`) under `law`.
#[uniffi::export]
pub fn privacy_deadlines(
    law: String,
    sent: String,
) -> Result<Vec<FfiPrivacyDeadline>, OnePassError> {
    let law = Law::from_id(&law).ok_or_else(|| invalid("law"))?;
    let sent = parse_date(&sent, "sent")?;
    Ok(deadlines::schedule(law, sent)
        .into_iter()
        .map(|d| FfiPrivacyDeadline {
            kind: d.kind.id().to_owned(),
            due: date_text(d.due),
        })
        .collect())
}

/// Seals the managed-mode profile (JSON) to the service's hybrid key: ML-KEM-1024 encapsulation
/// key (1568 bytes) then X25519 public key (32), as `/v1/config` publishes it.
#[uniffi::export]
pub fn privacy_seal_profile(
    agent_key: Vec<u8>,
    profile_json: String,
) -> Result<Vec<u8>, OnePassError> {
    if agent_key.len() != onepass_core::privacy::key::SEAL_PUBLIC_LEN {
        return Err(invalid("agent_key"));
    }
    Ok(seal_to(&agent_key, profile_json.as_bytes())?)
}

// -------------------------------------------------------------- session calls

#[uniffi::export]
impl Session {
    /// The distinct addresses of the readable vaults, most used first.
    pub fn privacy_emails(&self) -> Result<Vec<FfiVaultEmail>, OnePassError> {
        let items = self.with(live_items)?;
        Ok(emails::vault_emails(&items)
            .into_iter()
            .map(|e| FfiVaultEmail {
                address: e.address,
                items: e.items,
                relay: e.relay,
            })
            .collect())
    }

    /// The account's privacy key, base64url without padding (the `Privacy-Key` header).
    pub fn privacy_public_key(&self) -> Result<String, OnePassError> {
        self.with(|repo| {
            let k = repo.privacy_key()?;
            Ok(data_encoding::BASE64URL_NOPAD.encode(&k.public_key()))
        })
    }

    /// Signs one call to the privacy service: `target` is the path after the function base
    /// (`/v1/emails/check`), `created` Unix seconds; a fresh nonce each time.
    pub fn privacy_sign_request(
        &self,
        method: String,
        target: String,
        body: Vec<u8>,
        created: i64,
    ) -> Result<FfiPrivacySignedRequest, OnePassError> {
        let nonce = random_array::<16>()?;
        let h = self.with(|repo| {
            Ok(repo
                .privacy_key()?
                .sign_request(&method, &target, &body, created, nonce)?)
        })?;
        Ok(FfiPrivacySignedRequest {
            content_digest: h.content_digest,
            signature_input: h.signature_input,
            signature: h.signature,
            privacy_key: h.privacy_key,
        })
    }

    /// The breach check answer of the service, matched against the live Logins.
    pub fn privacy_breach_report(&self, answer: Vec<u8>) -> Result<FfiBreachCheck, OnePassError> {
        match breaches::parse_answer(&answer).map_err(|_| invalid("breach_answer"))? {
            CheckAnswer::Pending { retry_after } => Ok(FfiBreachCheck::Pending { retry_after }),
            CheckAnswer::Ok {
                checked_at,
                breaches: list,
            } => {
                let items = self.with(live_items)?;
                let findings = breaches::report(&list, &items)
                    .into_iter()
                    .map(|f| FfiBreachFinding {
                        name: f.breach.name,
                        title: f.breach.title,
                        domain: f.breach.domain,
                        breach_date: f.breach.breach_date,
                        added_date: f.breach.added_date,
                        pwn_count: f.breach.pwn_count,
                        data_classes: f.breach.data_classes,
                        is_verified: f.breach.is_verified,
                        is_spam_list: f.breach.is_spam_list,
                        is_fabricated: f.breach.is_fabricated,
                        description: f.breach.description,
                        severity: severity(f.severity),
                        change_password: f.change_password,
                        items: f.items.into_iter().map(item_ref).collect(),
                    })
                    .collect();
                Ok(FfiBreachCheck::Checked {
                    checked_at,
                    findings,
                })
            }
        }
    }

    /// Signs a mandate (spec 7.1): the text shown, its dates (`YYYY-MM-DD`), the sealed
    /// profile and the broker ids, in that order. Returns the 64-byte Ed25519 signature.
    pub fn privacy_sign_mandate(
        &self,
        text: String,
        starts: String,
        ends: String,
        sealed_profile: Vec<u8>,
        broker_ids: Vec<String>,
    ) -> Result<Vec<u8>, OnePassError> {
        parse_date(&starts, "starts")?;
        parse_date(&ends, "ends")?;
        let msg = mandate_message(&text, &starts, &ends, &sealed_profile, &broker_ids);
        self.with(|repo| Ok(repo.privacy_key()?.sign(&msg).to_vec()))
    }

    /// The tracked requests.
    pub fn privacy_requests(&self) -> Result<Vec<FfiPrivacyRequest>, OnePassError> {
        self.with(|repo| Ok(tracker_to_ffi(repo.privacy_tracker()?)))
    }

    /// Adds or replaces a request; returns the tracker.
    pub fn save_privacy_request(
        &self,
        request: FfiPrivacyRequest,
    ) -> Result<Vec<FfiPrivacyRequest>, OnePassError> {
        let now = OffsetDateTime::now_utc();
        self.with(|repo| {
            Ok(tracker_to_ffi(repo.save_privacy_request(
                request_to_core(request.clone()),
                now,
            )?))
        })
    }

    /// Removes a request; returns the tracker. `NotFound` when there was none.
    pub fn delete_privacy_request(
        &self,
        id: String,
    ) -> Result<Vec<FfiPrivacyRequest>, OnePassError> {
        let now = OffsetDateTime::now_utc();
        self.with(|repo| Ok(tracker_to_ffi(repo.delete_privacy_request(&id, now)?)))
    }

    /// Sites with an account that received personal data, flagged first.
    pub fn oversharing_report(&self) -> Result<Vec<FfiSharedSite>, OnePassError> {
        let now = OffsetDateTime::now_utc();
        let report = self.with(|repo| Ok(repo.oversharing_report(now)?))?;
        Ok(report
            .into_iter()
            .map(|s| FfiSharedSite {
                flagged: u32::try_from(s.flagged()).unwrap_or(u32::MAX),
                roles: s
                    .roles
                    .iter()
                    .map(|r| FfiSharedRole {
                        role: oversharing::name(&r.role),
                        sensitivity: sensitivity(r.sensitivity),
                        flagged: r.flagged,
                    })
                    .collect(),
                filled_by: s.filled_by.iter().map(|i| id_hex(*i)).collect(),
                accounts: s.accounts.iter().copied().map(item_ref).collect(),
                last_at: s.last_at,
                site: s.site,
            })
            .collect())
    }

    /// Forgets what `site` received. `false` when it had nothing.
    pub fn forget_shared_site(&self, site: String) -> Result<bool, OnePassError> {
        self.with(|repo| Ok(repo.forget_shared_site(&site)?))
    }

    /// Stops flagging `role` on `site`.
    pub fn dismiss_shared_role(&self, site: String, role: String) -> Result<(), OnePassError> {
        let role = role_of(&role)?;
        self.with(|repo| Ok(repo.dismiss_shared_role(&site, role)?))
    }

    /// Notes a fill done by the app itself (the iOS AutoFill extension), as the bridge does
    /// for the browser extension. `at` is Unix seconds.
    pub fn record_shared_fields(
        &self,
        site: String,
        item_id: String,
        roles: Vec<String>,
        intent: String,
        at: i64,
    ) -> Result<bool, OnePassError> {
        let item_id = parse_id(&item_id)?;
        let roles = roles
            .iter()
            .map(|r| role_of(r))
            .collect::<Result<Vec<_>, _>>()?;
        let intent = serde_json::from_value(serde_json::Value::String(intent))
            .map_err(|_| invalid("intent"))?;
        let at = from_ts(at)?;
        self.with(|repo| Ok(repo.record_shared_fields(&site, item_id, &roles, intent, at)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        let d = parse_date("2026-12-04", "d").unwrap();
        assert_eq!(date_text(d), "2026-12-04");
        assert!(parse_date("04/12/2026", "d").is_err());
    }

    #[test]
    fn deadlines_of_gdpr_and_bad_law() {
        let d = privacy_deadlines("gdpr".into(), "2026-01-31".into()).unwrap();
        assert_eq!(d[0].kind, "reply_due");
        assert_eq!(d[0].due, "2026-02-28");
        assert!(privacy_deadlines("nope".into(), "2026-01-31".into()).is_err());
    }

    #[test]
    fn letter_and_mailto() {
        let l = privacy_render_letter(
            "gdpr_en".into(),
            FfiLetterInput {
                full_name: "Ana Example".into(),
                email: "ana@example.com".into(),
                identifiers: vec![],
                contact: String::new(),
                date: "2026-12-04".into(),
                authority: String::new(),
                first_sent: None,
            },
        )
        .unwrap();
        assert!(l.body.contains("Ana Example"));
        let m = privacy_mailto("privacy@acme.example".into(), l).unwrap();
        assert!(m.starts_with("mailto:privacy@acme.example?"));
        assert_eq!(
            privacy_followup_template("gdpr_en".into()).unwrap(),
            "followup_gdpr_en"
        );
        assert!(privacy_followup_template("x".into()).is_err());
    }

    #[test]
    fn request_round_trips_through_ffi() {
        let r = PrivacyRequest {
            id: "0".repeat(32),
            target_id: "acme-com".into(),
            target_name: "Acme".into(),
            law: "gdpr".into(),
            channel: Channel::Email,
            to: "privacy@acme.example".into(),
            template: "gdpr_en".into(),
            mode: Mode::SelfSent,
            sent_at: Some(1),
            status: Status::Sent,
            status_at: 1,
            follow_ups: 0,
            managed_ref: None,
            note: String::new(),
        };
        assert_eq!(request_to_core(request_to_ffi(r.clone())), r);
    }

    #[test]
    fn bundled_broker_pack_lists_us_brokers() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../apple/PrivacyPack/cleon-brokers.json");
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        let us = broker_pack_brokers(bytes.clone(), FfiBrokerRegion::Us).unwrap();
        assert!(us.len() > 500);
        assert!(broker_pack_version(bytes).unwrap() > 0);
        assert!(broker_pack_brokers(b"{}".to_vec(), FfiBrokerRegion::Us).is_err());
    }

    #[test]
    fn seal_profile_needs_the_hybrid_key() {
        // The old 32-byte X25519 key is refused: no profile leaves without ML-KEM.
        assert!(privacy_seal_profile(vec![9; 32], "{}".into()).is_err());
        let public = onepass_core::crypto::HybridKemSecret::generate()
            .unwrap()
            .public()
            .unwrap()
            .to_bytes();
        let blob = privacy_seal_profile(public, "{}".into()).unwrap();
        assert_eq!(blob[0], 2);
    }

    #[test]
    fn roles_parse_by_serde_name() {
        assert_eq!(role_of("given_name").unwrap(), FieldRole::GivenName);
        assert!(role_of("nope").is_err());
    }
}
