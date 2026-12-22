//! Disclosure policy: which items the extension may see, what a summary
//! holds, and which values a fill gives (spec 7.2 to 7.4).
//!
//! A summary never holds a secret. A fill gives only fields marked for
//! autofill, and the current TOTP code, never the TOTP secret.

use onepass_core::Id;
use onepass_core::fill_plan::app_entry::{matches_app, valid_bundle_id};
use onepass_core::fill_plan::score::{Candidate, CandidateKind, MatchQuality as PlanQuality};
use onepass_core::model::usage::last_used_on;
use onepass_core::model::{
    Field, FieldType, FieldValue, Item, ItemType, LoginMethod, MatchRule, PasskeyCredential,
    Section,
};
use onepass_core::reference::otp_field_of;
use onepass_core::totp::{code_at, parse_otpauth, seconds_remaining, totp_from_secret};
use time::Date;
use zeroize::Zeroizing;

use crate::AppErrorCode;
use crate::api::{
    AddressOut, FillField, LicenseOut, LoyaltyOut, Method, PassportOut, Response, SecretString,
    Summary, SummaryKind,
};
use crate::origin::{MatchQuality, Origin, item_host, matches};
use crate::provider::{ProviderId, from_core, official_hosts};
use crate::service::VaultInfo;

/// Icon colors, picked by a hash of the title.
const ICON_COLORS: [&str; 8] = [
    "#5856D6", "#007AFF", "#34C759", "#FF9500", "#FF2D55", "#AF52DE", "#30B0C7", "#FF3B30",
];

/// May the extension see this item at all? Archived, trashed, hidden from
/// autofill and crypto wallet items never leave the host.
pub fn eligible(item: &Item) -> bool {
    !item.archived
        && item.trashed_at.is_none()
        && !item.hide_from_autofill
        && item.item_type != ItemType::CryptoWallet
}

/// The summary kind of an item type the extension handles.
pub fn summary_kind(t: ItemType) -> Option<SummaryKind> {
    match t {
        ItemType::Login => Some(SummaryKind::Login),
        ItemType::CreditCard => Some(SummaryKind::Card),
        ItemType::Identity => Some(SummaryKind::Identity),
        _ => None,
    }
}

/// Best match of any of the item URLs against the page, by the matcher
/// shared with the system AutoFill and the MCP. `Associated`: the item is
/// saved for a domain sharing its credentials with the page's, holds no URL
/// on the page's own site, and the user never picked it on this host (once
/// picked there, the match is `Domain` on that host).
pub fn item_match(item: &Item, page: &Origin) -> Option<MatchQuality> {
    crate::origin::item_match(item, page)
}

/// `item_match` without the associated tier: the item is for this very
/// site (or was already used on it). What linking a provider or attaching
/// a passkey needs.
pub fn direct_match(item: &Item, page: &Origin) -> Option<MatchQuality> {
    item_match(item, page).filter(|q| *q != MatchQuality::Associated)
}

/// The ranking envelope of an item for `fill_plan::score::order`. No usage
/// and no typed username yet: the score is the match quality alone.
pub fn to_candidate(item: &Item, q: PlanQuality) -> Candidate {
    Candidate {
        item_id: item.id,
        kind: match item.item_type {
            ItemType::CreditCard => CandidateKind::Card,
            ItemType::Identity => CandidateKind::Identity,
            _ => CandidateKind::Login,
        },
        quality: q,
        favorite: item.favorite,
        // Nanoseconds, so two saves in one second keep their order.
        updated_at: i64::try_from(item.updated_at.unix_timestamp_nanos()).unwrap_or(i64::MAX),
        title: item.title.clone(),
        username_hash: None,
        usage: None,
        has_totp: item.item_type == ItemType::Login && otp_field(item).is_some(),
        affinity: 0,
        hint: 0,
        // The caller says when it knows the vault (`plan_fill`).
        private_vault: false,
    }
}

/// The logins for the Mac app `bundle_id`, as candidates: the eligible
/// logins with an app entry for it (`Exact`); when none has one, the
/// eligible logins whose title holds, as a whole word, a word of `title`
/// longer than two characters and not in `TITLE_STOP_WORDS`, compared
/// without case or accents (`Other`). Never another item type.
/// Nothing for an invalid bundle id.
pub fn app_candidates(items: &[Item], bundle_id: &str, title: Option<&str>) -> Vec<Candidate> {
    if !valid_bundle_id(bundle_id) {
        return Vec::new();
    }
    let logins = || {
        items
            .iter()
            .filter(|i| i.item_type == ItemType::Login && eligible(i))
    };
    let entries: Vec<Candidate> = logins()
        .filter(|i| matches_app(i, bundle_id))
        .map(|i| to_candidate(i, PlanQuality::Exact))
        .collect();
    if !entries.is_empty() {
        return entries;
    }
    let words: Vec<String> = name_words(title.unwrap_or_default())
        .into_iter()
        .filter(|w| w.chars().count() > 2 && !TITLE_STOP_WORDS.contains(&w.as_str()))
        .collect();
    if words.is_empty() {
        return Vec::new();
    }
    logins()
        .filter(|i| {
            let t = name_words(&i.title);
            words.iter().any(|w| t.contains(w))
        })
        .map(|i| to_candidate(i, PlanQuality::Other))
        .collect()
}

/// Words of a sign-in window title that name no service: never matched
/// against item titles (folded, as `name_words` gives them).
const TITLE_STOP_WORDS: [&str; 13] = [
    "sign",
    "signin",
    "login",
    "log",
    "password",
    "account",
    "welcome",
    "connexion",
    "connecter",
    "se",
    "mot",
    "passe",
    "compte",
];

/// `SHA-256(salt || lowercase(trim(username)))`: what `plan_fill`
/// compares with the hash the extension made of a typed username.
pub fn username_hash(salt: &[u8; 32], username: &str) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(salt);
    ctx.update(username.trim().to_lowercase().as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Candidates of one kind for `fill_plan::plan`, with their memory of
/// `site`: `last_on_site` for the one entry used last among them (a tie
/// to the higher count, then the lowest item id), `same_shape`
/// when the entry saw `shape` (the main form's roles). A login also
/// carries the salted hash of its identifier.
pub fn plan_candidates(
    items: &[(&Item, PlanQuality)],
    site: &str,
    shape: Option<[u8; 16]>,
    salt: &[u8; 32],
) -> Vec<Candidate> {
    let last = last_used_on(items.iter().map(|(i, _)| *i), site);
    items
        .iter()
        .map(|(i, q)| {
            let mut c = to_candidate(i, *q);
            if i.item_type == ItemType::Login {
                c.username_hash = login_identifier(i).map(|u| username_hash(salt, u));
            }
            c.usage = i.usage_signal(site, last, shape);
            c
        })
        .collect()
}

/// The plan quality of a bridge match (`None` is no match: `Other`).
pub fn plan_quality(q: Option<MatchQuality>) -> PlanQuality {
    match q {
        Some(MatchQuality::ExactHost) => PlanQuality::Exact,
        Some(MatchQuality::Domain) => PlanQuality::Domain,
        Some(MatchQuality::Associated) => PlanQuality::Associated,
        None => PlanQuality::Other,
    }
}

/// Is this a login of `p`: a URL whose host is an official host of `p`?
/// URLs with rule `Never` do not count.
pub fn is_provider_account(item: &Item, p: ProviderId) -> bool {
    item.item_type == ItemType::Login
        && item.urls.iter().any(|u| {
            u.rule != MatchRule::Never
                && item_host(&u.url).is_some_and(|h| official_hosts(p).contains(&h.as_str()))
        })
}

/// Does an item URL on an official host of `p` match the provider page
/// under its own rule (path for `ExactUrl`, explicit port)?
pub fn provider_url_matches(item: &Item, p: ProviderId, page: &Origin) -> bool {
    item.urls.iter().any(|u| {
        item_host(&u.url).is_some_and(|h| official_hosts(p).contains(&h.as_str()))
            && matches(&u.url, u.rule, page).is_some_and(|q| q != MatchQuality::Associated)
    })
}

fn text_of(f: &Field) -> Option<&str> {
    match &f.value {
        FieldValue::Text(s)
        | FieldValue::Email(s)
        | FieldValue::Phone(s)
        | FieldValue::Url(s)
        | FieldValue::Menu(s) => {
            let t = s.trim();
            (!t.is_empty()).then_some(t)
        }
        _ => None,
    }
}

/// Non secret text of a field, whatever its autofill flag (for display).
fn display_text<'a>(item: &'a Item, id: &str) -> Option<&'a str> {
    item.field(id).and_then(text_of)
}

/// Non secret text of a field marked for autofill.
fn fillable_text(item: &Item, id: &str) -> Option<String> {
    item.field(id)
        .filter(|f| f.autofill)
        .and_then(text_of)
        .map(str::to_owned)
}

/// Id of the repeatable passkey field of a login.
pub const PASSKEYS: &str = "passkeys";

/// Every passkey of an item, in field order.
pub fn passkeys(item: &Item) -> impl Iterator<Item = &PasskeyCredential> {
    item.sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.id == PASSKEYS)
        .filter_map(|f| match &f.value {
            FieldValue::Passkey(p) => Some(p),
            _ => None,
        })
}

/// Puts a passkey in the first empty `passkeys` field, or in a copy right
/// after the last one (the field is repeatable); a login without the field
/// gets one at the end of its first section. As the macOS AutoFill does.
pub fn add_passkey(item: &mut Item, cred: PasskeyCredential) {
    let mut last = None;
    for (si, s) in item.sections.iter_mut().enumerate() {
        for (fi, f) in s.fields.iter_mut().enumerate() {
            if f.id == PASSKEYS && f.kind == FieldType::Passkey {
                if f.value == FieldValue::Empty {
                    f.value = FieldValue::Passkey(cred);
                    return;
                }
                last = Some((si, fi));
            }
        }
    }
    let value = FieldValue::Passkey(cred);
    if let Some((si, fi)) = last
        && let Some(section) = item.sections.get_mut(si)
        && let Some(field) = section.fields.get(fi)
    {
        let mut copy = field.clone();
        copy.value = value;
        section.fields.insert(fi + 1, copy);
        return;
    }
    let field = Field {
        id: PASSKEYS.to_owned(),
        label: "Passkeys".to_owned(),
        kind: FieldType::Passkey,
        value,
        required: false,
        repeatable: true,
        autofill: true,
    };
    match item.sections.first_mut() {
        Some(section) => section.fields.push(field),
        None => item.sections.push(Section {
            id: "main".to_owned(),
            label: "Connexion".to_owned(),
            fields: vec![field],
        }),
    }
}

/// The identifier of a login: its `username`, else its `email`.
pub fn login_identifier(item: &Item) -> Option<&str> {
    display_text(item, "username").or_else(|| display_text(item, "email"))
}

/// Stored password of a login, whatever its autofill flag. Never sent:
/// for comparisons only.
pub fn stored_password(item: &Item) -> Option<&Zeroizing<String>> {
    match item.field("password").map(|f| &f.value) {
        Some(FieldValue::Password(s)) => Some(s),
        _ => None,
    }
}

fn last_four(number: &str) -> String {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 4 {
        return String::new();
    }
    let tail: String = digits[digits.len() - 4..].iter().collect();
    format!("\u{2022}\u{2022}\u{2022}\u{2022} {tail}")
}

/// Subtitle of a summary: identifier, last four card digits, or name.
pub fn subtitle(item: &Item) -> String {
    match item.item_type {
        ItemType::Login => login_identifier(item).unwrap_or_default().to_owned(),
        ItemType::CreditCard => match item.field("number").map(|f| &f.value) {
            Some(FieldValue::Concealed(n)) => last_four(n),
            Some(FieldValue::Text(n)) => last_four(n),
            _ => String::new(),
        },
        ItemType::Identity => {
            let first = display_text(item, "first_name").unwrap_or_default();
            let last = display_text(item, "last_name").unwrap_or_default();
            format!("{first} {last}").trim().to_owned()
        }
        _ => String::new(),
    }
}

/// First alphanumeric character of the title, upper case; `?` if none.
pub fn icon_letter(title: &str) -> String {
    title
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "?".to_owned())
}

/// One of eight colors, from a FNV-1a hash of the title.
pub fn icon_color(title: &str) -> &'static str {
    let mut h: u32 = 0x811c_9dc5;
    for b in title.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    ICON_COLORS[(h % 8) as usize]
}

/// A password the extension could fill: present and marked for autofill.
fn has_password(item: &Item) -> bool {
    item.field("password")
        .is_some_and(|f| f.autofill && matches!(&f.value, FieldValue::Password(p) if !p.is_empty()))
}

/// The filled OTP field of an item, if it is marked for autofill.
pub fn otp_field(item: &Item) -> Option<&Field> {
    otp_field_of(item).ok().filter(|f| f.autofill)
}

/// Current TOTP code and seconds remaining. `Ok(None)` when the item has
/// no OTP field marked for autofill; `internal` when its value does not
/// parse. An `otpauth://` URI is parsed as one, anything else as a bare
/// base32 secret (as the `core` resolves `totp`).
pub fn totp_now(
    item: &Item,
    now: u64,
) -> std::result::Result<Option<(SecretString, u32)>, AppErrorCode> {
    const OTPAUTH: &str = "otpauth://";
    let Some(field) = otp_field(item) else {
        return Ok(None);
    };
    let FieldValue::Otp(value) = &field.value else {
        return Ok(None);
    };
    let value = value.trim();
    let cfg = if value
        .get(..OTPAUTH.len())
        .is_some_and(|h| h.eq_ignore_ascii_case(OTPAUTH))
    {
        parse_otpauth(value)
    } else {
        totp_from_secret(value)
    }
    .map_err(|_| AppErrorCode::Internal)?;
    let code = Zeroizing::new(code_at(&cfg, now).map_err(|_| AppErrorCode::Internal)?);
    Ok(Some((SecretString(code), seconds_remaining(&cfg, now))))
}

/// A summary of an item for the extension. `account_email` gives the
/// identifier of the provider account item a sign-in method points to.
pub fn summarize(
    vault: &VaultInfo,
    item: &Item,
    quality: Option<MatchQuality>,
    account_email: &dyn Fn(Id) -> Option<String>,
) -> Summary {
    let methods = item
        .login_methods
        .iter()
        .filter_map(|m| match m {
            LoginMethod::Provider {
                provider,
                account,
                relay_email,
            } => Some(Method {
                provider: from_core(provider)?,
                account_email: account_email(*account)
                    .or_else(|| relay_email.clone())
                    .unwrap_or_default(),
            }),
            _ => None,
        })
        .collect();
    Summary {
        item_id: item.id.to_string(),
        vault_id: vault.id.to_string(),
        vault_name: vault.name.clone(),
        title: item.title.clone(),
        subtitle: subtitle(item),
        kind: summary_kind(item.item_type).unwrap_or(SummaryKind::Login),
        icon_letter: icon_letter(&item.title),
        icon_color: icon_color(&item.title).to_owned(),
        has_password: has_password(item),
        has_totp: otp_field(item).is_some(),
        methods,
        match_quality: quality,
        associated: quality == Some(MatchQuality::Associated),
        account: vault.account.as_ref().map(|a| a.label.clone()),
        email: match item.item_type {
            ItemType::Identity => display_text(item, "email")
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(str::to_owned),
            _ => None,
        },
    }
}

/// Values of a login fill: only the fields asked for, only those marked
/// for autofill, and the TOTP code of the moment (a TOTP that does not
/// parse is left out).
pub fn login_secrets(item: &Item, fields: &[FillField], now: u64) -> Response {
    let username = fields
        .contains(&FillField::Username)
        .then(|| fillable_text(item, "username").or_else(|| fillable_text(item, "email")))
        .flatten();
    let password = fields
        .contains(&FillField::Password)
        .then(|| {
            item.field("password")
                .filter(|f| f.autofill)
                .and_then(|f| match &f.value {
                    FieldValue::Password(s) if !s.is_empty() => Some(SecretString(s.clone())),
                    _ => None,
                })
        })
        .flatten();
    let totp = fields
        .contains(&FillField::Totp)
        .then(|| totp_now(item, now).ok().flatten().map(|(code, _)| code))
        .flatten();
    Response::Login {
        username,
        password,
        totp,
    }
}

fn fillable_secret(item: &Item, id: &str) -> Option<SecretString> {
    item.field(id)
        .filter(|f| f.autofill)
        .and_then(|f| match &f.value {
            FieldValue::Concealed(s) | FieldValue::Password(s) if !s.trim().is_empty() => {
                Some(SecretString(s.clone()))
            }
            FieldValue::Text(s) if !s.trim().is_empty() => {
                Some(SecretString(Zeroizing::new(s.clone())))
            }
            _ => None,
        })
}

/// Values of a card fill. Month `MM` and year `YYYY`, empty when unknown.
pub fn card_values(item: &Item) -> Response {
    let (exp_month, exp_year) = match item.field("expiry").filter(|f| f.autofill) {
        Some(Field {
            value: FieldValue::MonthYear { year, month },
            ..
        }) => (format!("{month:02}"), format!("{year:04}")),
        _ => (String::new(), String::new()),
    };
    Response::Card {
        cardholder: fillable_text(item, "cardholder").unwrap_or_default(),
        number: fillable_secret(item, "number").unwrap_or_default(),
        exp_month,
        exp_year,
        cvv: fillable_secret(item, "cvv"),
    }
}

/// A date field marked for autofill, `YYYY-MM-DD`.
fn fillable_date(item: &Item, id: &str) -> Option<String> {
    item.field(id)
        .filter(|f| f.autofill)
        .and_then(|f| match &f.value {
            FieldValue::Date(d) => Some(format!(
                "{:04}-{:02}-{:02}",
                d.year(),
                u8::from(d.month()),
                d.day()
            )),
            _ => None,
        })
}

/// Lower case words without accents, split on anything that is not a
/// letter or a digit (spaces, hyphens, dots, apostrophes).
fn name_words(s: &str) -> Vec<String> {
    use unicode_normalization::UnicodeNormalization;
    use unicode_normalization::char::is_combining_mark;
    let folded: String = s
        .nfd()
        .filter(|c| !is_combining_mark(*c))
        .collect::<String>()
        .to_lowercase();
    folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `needle`, non empty, as consecutive words of `hay`.
fn has_run(hay: &[String], needle: &[String]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Sex as the extension reads it: `f`, `m`, `x` (spec 2026-11-06 section
/// 7). The vault menu (`Féminin`, `Masculin`, `Autre`) or a free text from
/// the table; anything else is unknown.
pub fn canonical_sex(s: &str) -> Option<&'static str> {
    const M: &[&str] = &[
        "m",
        "h",
        "homme",
        "masculin",
        "male",
        "man",
        "mannlich",
        "hombre",
        "masculino",
        "maschio",
        "uomo",
        "maschile",
        "mannelijk",
    ];
    const F: &[&str] = &[
        "f",
        "femme",
        "feminin",
        "female",
        "woman",
        "weiblich",
        "mujer",
        "femenino",
        "femmina",
        "donna",
        "femminile",
        "feminino",
        "mulher",
        "vrouw",
        "vrouwelijk",
    ];
    const X: &[&str] = &[
        "x",
        "autre",
        "other",
        "divers",
        "diverse",
        "otro",
        "altro",
        "outro",
        "anders",
        "non binaire",
        "non binary",
    ];
    let key = name_words(s).join(" ");
    [("m", M), ("f", F), ("x", X)]
        .into_iter()
        .find(|(_, words)| words.contains(&key.as_str()))
        .map(|(c, _)| c)
}

fn fillable_sex(item: &Item) -> Option<String> {
    fillable_text(item, "sex")
        .and_then(|s| canonical_sex(&s))
        .map(str::to_owned)
}

/// Is the document's holder the person of `identity` (R2 rule 1)? Names
/// fold case, accents, hyphens and spaces. A passport: the same last name,
/// and the identity's first name(s) are the first of its first names. A
/// license: the identity's first and last names are words of its full name.
fn is_holder(identity: &Item, doc: &Item) -> bool {
    let words = |i: &Item, id: &str| name_words(display_text(i, id).unwrap_or_default());
    let (first, last) = (words(identity, "first_name"), words(identity, "last_name"));
    if first.is_empty() || last.is_empty() {
        return false;
    }
    match doc.item_type {
        ItemType::Passport => {
            words(doc, "last_name") == last && words(doc, "first_names").starts_with(&first)
        }
        ItemType::DriverLicense => {
            let full = words(doc, "full_name");
            has_run(&full, &first) && has_run(&full, &last)
        }
        _ => false,
    }
}

fn expired(doc: &Item, today: Date) -> bool {
    matches!(doc.field("expiry").map(|f| &f.value), Some(FieldValue::Date(d)) if *d < today)
}

/// The passport or driver license (`kind`) of the person of `identity`
/// among `items` (R2): eligible documents whose holder is the person, the
/// only one, or of several the most recently saved that has not expired;
/// with none, the only document of a vault with exactly one identity.
/// Anything else, none: a guess would write someone else's papers.
pub fn associated_document<'a>(
    identity: &Item,
    items: &'a [Item],
    kind: ItemType,
    today: Date,
) -> Option<&'a Item> {
    let docs: Vec<&Item> = items
        .iter()
        .filter(|i| i.item_type == kind && eligible(i))
        .collect();
    let holders: Vec<&Item> = docs
        .iter()
        .copied()
        .filter(|d| is_holder(identity, d))
        .collect();
    match holders.len() {
        0 => {
            let identities = items
                .iter()
                .filter(|i| i.item_type == ItemType::Identity && eligible(i))
                .count();
            (identities == 1 && docs.len() == 1).then(|| docs[0])
        }
        1 => Some(holders[0]),
        _ => holders
            .into_iter()
            .filter(|d| !expired(d, today))
            .max_by_key(|d| d.updated_at),
    }
}

/// The loyalty program of the page: exactly one eligible reward program
/// or membership with a URL matching the page (the login rule), else none.
pub fn site_loyalty<'a>(items: &'a [Item], page: &Origin) -> Option<&'a Item> {
    let mut found = items.iter().filter(|i| {
        matches!(i.item_type, ItemType::RewardProgram | ItemType::Membership)
            && eligible(i)
            && direct_match(i, page).is_some()
    });
    let one = found.next()?;
    found.next().is_none().then_some(one)
}

/// Values of a passport given with an identity.
pub fn passport_values(doc: &Item) -> PassportOut {
    PassportOut {
        first_names: fillable_text(doc, "first_names"),
        last_name: fillable_text(doc, "last_name"),
        number: fillable_secret(doc, "number"),
        issuing_country: fillable_text(doc, "issuing_country"),
        issued_on: fillable_date(doc, "issued_on"),
        expiry: fillable_date(doc, "expiry"),
        nationality: fillable_text(doc, "nationality"),
        sex: fillable_sex(doc),
        birth_date: fillable_date(doc, "birth_date"),
        birth_place: fillable_text(doc, "birth_place"),
    }
}

/// Values of a driver license given with an identity.
pub fn license_values(doc: &Item) -> LicenseOut {
    LicenseOut {
        number: fillable_secret(doc, "number"),
        country: fillable_text(doc, "country"),
        issued_on: fillable_date(doc, "issued_on"),
        expiry: fillable_date(doc, "expiry"),
    }
}

/// Values of a loyalty program, none without a member number.
pub fn loyalty_values(item: &Item) -> Option<LoyaltyOut> {
    let program = match item.item_type {
        ItemType::RewardProgram => fillable_text(item, "company"),
        _ => fillable_text(item, "organization"),
    };
    Some(LoyaltyOut {
        number: fillable_secret(item, "member_number")?,
        program,
    })
}

/// Values of an identity fill: the person, never a document.
pub fn identity_values(item: &Item) -> Response {
    let birthday = fillable_date(item, "birth_date");
    let address = item
        .field("address")
        .filter(|f| f.autofill)
        .and_then(|f| match &f.value {
            FieldValue::Address(a) => Some(AddressOut {
                line1: a.line1.clone(),
                line2: a.line2.clone(),
                city: a.city.clone(),
                postal_code: a.postal_code.clone(),
                region: a.region.clone(),
                country: a.country.clone(),
            }),
            _ => None,
        });
    Response::Identity {
        given_name: fillable_text(item, "first_name"),
        family_name: fillable_text(item, "last_name"),
        email: fillable_text(item, "email"),
        tel: fillable_text(item, "mobile_phone")
            .or_else(|| fillable_text(item, "home_phone"))
            .or_else(|| fillable_text(item, "work_phone")),
        organization: fillable_text(item, "company"),
        birthday,
        address,
        honorific: fillable_text(item, "honorific"),
        middle_name: fillable_text(item, "middle_name"),
        birth_name: fillable_text(item, "birth_name"),
        sex: fillable_sex(item),
        birth_place: fillable_text(item, "birth_place"),
        nationality: fillable_text(item, "nationality"),
        job_title: fillable_text(item, "job_title"),
        department: fillable_text(item, "department"),
        website: fillable_text(item, "website"),
        work_tel: fillable_text(item, "work_phone"),
        vat_number: fillable_text(item, "vat_number"),
        company_registration: fillable_text(item, "company_registration"),
        passport: None,
        driver_license: None,
        loyalty: None,
    }
}

/// Value of a password or concealed field marked for autofill, for
/// `reveal`. Any other field kind (OTP secret, mnemonic, keys) is
/// `not_allowed`; a missing field is `not_found`.
pub fn reveal_value(item: &Item, field: &str) -> std::result::Result<SecretString, AppErrorCode> {
    let f = item.field(field).ok_or(AppErrorCode::NotFound)?;
    if !f.autofill {
        return Err(AppErrorCode::NotAllowed);
    }
    match &f.value {
        FieldValue::Password(s) | FieldValue::Concealed(s) => Ok(SecretString(s.clone())),
        _ => Err(AppErrorCode::NotAllowed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_letter_skips_punctuation() {
        assert_eq!(icon_letter("  (atlas) Cloud"), "A");
        assert_eq!(icon_letter("élan"), "É");
        assert_eq!(icon_letter("--"), "?");
    }

    #[test]
    fn icon_color_is_stable_and_from_the_palette() {
        assert_eq!(icon_color("Atlas Cloud"), icon_color("Atlas Cloud"));
        assert!(ICON_COLORS.contains(&icon_color("x")));
    }

    #[test]
    fn last_four_digits_only() {
        assert_eq!(
            last_four("4242 4242 4242 4242"),
            "\u{2022}\u{2022}\u{2022}\u{2022} 4242"
        );
        assert_eq!(last_four("12"), "");
    }
}
