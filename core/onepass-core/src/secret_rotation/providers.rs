//! The providers (spec 4.1). Each one builds requests and reads answers;
//! none keeps a response body in an error.

use data_encoding::{BASE64, BASE64URL_NOPAD};
use serde::Deserialize;
use time::{Date, Duration, Month, OffsetDateTime};
use zeroize::Zeroizing;

use crate::model::{FieldValue, Item};

use super::http::{Http, HttpRequest, HttpResponse, Method};
use super::policy::{Policy, ProviderKind};
use super::{RotationError, Step};

/// Verification attempts for Azure: a new client secret takes a while to
/// reach every token endpoint.
const AZURE_VERIFY_ATTEMPTS: u32 = 6;
const AZURE_VERIFY_PAUSE_MS: u64 = 5_000;

const OPENAI: &str = "https://api.openai.com/v1";
const GITHUB: &str = "https://api.github.com";
const GRAPH: &str = "https://graph.microsoft.com/v1.0";
const LOGIN: &str = "https://login.microsoftonline.com";
const STRIPE: &str = "https://api.stripe.com/v1";

/// What a provider needs to act.
pub(crate) struct Ctx<'a> {
    pub item: &'a Item,
    /// The admin item, or the item itself when the policy names none.
    pub admin: &'a Item,
    pub policy: &'a Policy,
    pub http: &'a dyn Http,
    pub now: OffsetDateTime,
}

/// A secret the provider issued (or the user brought).
pub(crate) struct Issued {
    pub value: Zeroizing<String>,
    pub key_id: Option<String>,
    pub expires_on: Option<Date>,
}

/// How a revocation went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Revoked {
    Done,
    /// No API, or no provider id for this key: the user revokes it.
    Manual,
}

type R<T> = Result<T, RotationError>;

fn send(ctx: &Ctx<'_>, step: Step, req: HttpRequest) -> R<HttpResponse> {
    ctx.http
        .send(req)
        .map_err(|e| RotationError::Transport(step, e))
}

fn expect_ok(step: Step, resp: &HttpResponse) -> R<()> {
    if resp.ok() {
        Ok(())
    } else {
        Err(RotationError::Provider(step, resp.status))
    }
}

/// Text of a field of `item` (any text-like kind).
fn field_text(item: &Item, id: &str) -> Option<Zeroizing<String>> {
    match &item.field(id)?.value {
        FieldValue::Text(s) | FieldValue::Url(s) | FieldValue::Menu(s) => {
            Some(Zeroizing::new(s.trim().to_owned()))
        }
        FieldValue::Concealed(s) | FieldValue::Password(s) => Some(s.clone()),
        _ => None,
    }
    .filter(|s| !s.trim().is_empty())
}

fn admin_field(ctx: &Ctx<'_>, id: &'static str) -> R<Zeroizing<String>> {
    field_text(ctx.admin, id).ok_or(RotationError::AdminField(id))
}

/// A parameter that goes into a URL path: ASCII letters, digits, `-`, `_`.
fn path_param(ctx: &Ctx<'_>, name: &'static str) -> R<String> {
    let v = ctx.policy.param(name).ok_or(RotationError::Param(name))?;
    let ok = !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| v.to_owned()).ok_or(RotationError::Param(name))
}

/// `YYYY-MM-DD` at the start of `s` (RFC 3339 timestamps, GitHub's
/// `2026-12-29 00:00:00 UTC`).
pub(crate) fn date_prefix(s: &str) -> Option<Date> {
    let d = s.get(..10)?;
    let mut parts = d.split('-');
    let y: i32 = parts.next()?.parse().ok()?;
    let m: u8 = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    Date::from_calendar_date(y, Month::try_from(m).ok()?, day).ok()
}

fn iso_midnight(d: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}T00:00:00Z",
        d.year(),
        u8::from(d.month()),
        d.day()
    )
}

fn label(ctx: &Ctx<'_>) -> String {
    let d = super::policy::utc_date(ctx.now);
    let title: String = ctx.item.title.chars().take(40).collect();
    format!(
        "Cleon {title} {:04}-{:02}-{:02}",
        d.year(),
        u8::from(d.month()),
        d.day()
    )
}

pub(crate) fn issue(ctx: &Ctx<'_>) -> R<Issued> {
    match ctx.policy.provider {
        ProviderKind::OpenAi => openai_issue(ctx),
        ProviderKind::Azure => azure_issue(ctx),
        ProviderKind::GithubApp => github_app_issue(ctx),
        ProviderKind::GithubPat | ProviderKind::Stripe | ProviderKind::Manual => {
            Err(RotationError::NeedsValue)
        }
    }
}

/// Checks `issued` authenticates; may fill its expiry from the answer.
pub(crate) fn verify(ctx: &Ctx<'_>, issued: &mut Issued) -> R<()> {
    match ctx.policy.provider {
        ProviderKind::OpenAi => {
            let req =
                HttpRequest::new(Method::Get, format!("{OPENAI}/models")).bearer(&issued.value);
            verdict(&send(ctx, Step::Verify, req)?, &[])
        }
        ProviderKind::Azure => azure_verify(ctx, &issued.value),
        ProviderKind::GithubApp => {
            let req = github(Method::Get, "/installation/repositories").bearer(&issued.value);
            verdict(&send(ctx, Step::Verify, req)?, &[])
        }
        ProviderKind::GithubPat => {
            let req = github(Method::Get, "/user").bearer(&issued.value);
            let resp = send(ctx, Step::Verify, req)?;
            verdict(&resp, &[])?;
            if let Some(on) = resp
                .header("github-authentication-token-expiration")
                .and_then(date_prefix)
            {
                issued.expires_on = Some(on);
            }
            Ok(())
        }
        ProviderKind::Stripe => {
            // A restricted key without the balance permission gets 403:
            // it authenticated. 401 means the key is not valid.
            let req =
                HttpRequest::new(Method::Get, format!("{STRIPE}/balance")).bearer(&issued.value);
            verdict(&send(ctx, Step::Verify, req)?, &[403])
        }
        ProviderKind::Manual => match ctx.policy.param("verify_url") {
            None => Ok(()),
            Some(url) => {
                let url_ok = url.starts_with("https://")
                    && url.len() <= 2048
                    && url.bytes().all(|b| (0x21..=0x7e).contains(&b));
                if !url_ok {
                    return Err(RotationError::Param("verify_url"));
                }
                let req = HttpRequest::new(Method::Get, url.to_owned()).bearer(&issued.value);
                verdict(&send(ctx, Step::Verify, req)?, &[])
            }
        },
    }
}

/// 2xx, or one of `also`, passes; 401 and 403 mean the secret failed;
/// anything else is a provider error.
fn verdict(resp: &HttpResponse, also: &[u16]) -> R<()> {
    if resp.ok() || also.contains(&resp.status) {
        Ok(())
    } else if matches!(resp.status, 400 | 401 | 403) {
        Err(RotationError::VerifyFailed)
    } else {
        Err(RotationError::Provider(Step::Verify, resp.status))
    }
}

/// Revokes a secret. `key_id` is the provider id recorded at issue time.
pub(crate) fn revoke(ctx: &Ctx<'_>, key_id: Option<&str>, value: &str) -> R<Revoked> {
    match ctx.policy.provider {
        ProviderKind::OpenAi => {
            let Some(id) = key_id.filter(|i| safe_segment(i)) else {
                return Ok(Revoked::Manual);
            };
            let project = path_param(ctx, "project_id")?;
            let admin = admin_field(ctx, "key")?;
            let req = HttpRequest::new(
                Method::Delete,
                format!("{OPENAI}/organization/projects/{project}/service_accounts/{id}"),
            )
            .bearer(&admin);
            gone_or_ok(&send(ctx, Step::Revoke, req)?)
        }
        ProviderKind::Azure => {
            let Some(id) = key_id.filter(|i| safe_segment(i)) else {
                return Ok(Revoked::Manual);
            };
            let app = path_param(ctx, "app_object_id")?;
            let token = azure_admin_token(ctx)?;
            let req = HttpRequest::new(
                Method::Post,
                format!("{GRAPH}/applications/{app}/removePassword"),
            )
            .bearer(&token)
            .json(&serde_json::json!({ "keyId": id }));
            gone_or_ok(&send(ctx, Step::Revoke, req)?)
        }
        ProviderKind::GithubApp => {
            // The token revokes itself; an expired one answers 401.
            let req = github(Method::Delete, "/installation/token").bearer(value);
            let resp = send(ctx, Step::Revoke, req)?;
            if resp.ok() || resp.status == 401 {
                Ok(Revoked::Done)
            } else {
                Err(RotationError::Provider(Step::Revoke, resp.status))
            }
        }
        ProviderKind::GithubPat | ProviderKind::Stripe | ProviderKind::Manual => {
            Ok(Revoked::Manual)
        }
    }
}

fn gone_or_ok(resp: &HttpResponse) -> R<Revoked> {
    if resp.ok() || resp.status == 404 {
        Ok(Revoked::Done)
    } else {
        Err(RotationError::Provider(Step::Revoke, resp.status))
    }
}

fn safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// OpenAI: one project service account per rotation.

#[derive(Deserialize)]
struct OpenAiServiceAccount {
    id: String,
    api_key: OpenAiKey,
}

#[derive(Deserialize)]
struct OpenAiKey {
    value: Zeroizing<String>,
}

fn openai_issue(ctx: &Ctx<'_>) -> R<Issued> {
    let project = path_param(ctx, "project_id")?;
    let admin = admin_field(ctx, "key")?;
    let req = HttpRequest::new(
        Method::Post,
        format!("{OPENAI}/organization/projects/{project}/service_accounts"),
    )
    .bearer(&admin)
    .json(&serde_json::json!({ "name": label(ctx) }));
    let resp = send(ctx, Step::Issue, req)?;
    expect_ok(Step::Issue, &resp)?;
    let sa: OpenAiServiceAccount = resp.parse().ok_or(RotationError::Malformed(Step::Issue))?;
    if sa.api_key.value.is_empty() || !safe_segment(&sa.id) {
        return Err(RotationError::Malformed(Step::Issue));
    }
    Ok(Issued {
        value: sa.api_key.value,
        key_id: Some(sa.id),
        expires_on: None,
    })
}

// Azure: Microsoft Graph addPassword / removePassword on the application.

#[derive(Deserialize)]
struct AzureToken {
    access_token: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AzurePassword {
    key_id: String,
    secret_text: Zeroizing<String>,
    end_date_time: Option<String>,
}

fn azure_token(
    ctx: &Ctx<'_>,
    step: Step,
    client_id: &str,
    secret: &str,
) -> R<Result<Zeroizing<String>, u16>> {
    let tenant = path_param(ctx, "tenant_id")?;
    let req =
        HttpRequest::new(Method::Post, format!("{LOGIN}/{tenant}/oauth2/v2.0/token")).form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", secret),
            ("scope", "https://graph.microsoft.com/.default"),
        ]);
    let resp = send(ctx, step, req)?;
    if !resp.ok() {
        return Ok(Err(resp.status));
    }
    let t: AzureToken = resp.parse().ok_or(RotationError::Malformed(step))?;
    Ok(Ok(t.access_token))
}

fn azure_admin_token(ctx: &Ctx<'_>) -> R<Zeroizing<String>> {
    let client_id = admin_field(ctx, "client_id")?;
    let secret = admin_field(ctx, "secret")?;
    azure_token(ctx, Step::Auth, &client_id, &secret)?
        .map_err(|s| RotationError::Provider(Step::Auth, s))
}

fn azure_issue(ctx: &Ctx<'_>) -> R<Issued> {
    let app = path_param(ctx, "app_object_id")?;
    let token = azure_admin_token(ctx)?;
    let today = super::policy::utc_date(ctx.now);
    let life =
        ctx.policy.interval_days.map_or(180, i64::from) + i64::from(ctx.policy.grace_days) + 30;
    let end = today.checked_add(Duration::days(life)).unwrap_or(today);
    let req = HttpRequest::new(
        Method::Post,
        format!("{GRAPH}/applications/{app}/addPassword"),
    )
    .bearer(&token)
    .json(&serde_json::json!({
        "passwordCredential": { "displayName": label(ctx), "endDateTime": iso_midnight(end) }
    }));
    let resp = send(ctx, Step::Issue, req)?;
    expect_ok(Step::Issue, &resp)?;
    let p: AzurePassword = resp.parse().ok_or(RotationError::Malformed(Step::Issue))?;
    if p.secret_text.is_empty() || !safe_segment(&p.key_id) {
        return Err(RotationError::Malformed(Step::Issue));
    }
    Ok(Issued {
        value: p.secret_text,
        key_id: Some(p.key_id),
        expires_on: p.end_date_time.as_deref().and_then(date_prefix),
    })
}

fn azure_verify(ctx: &Ctx<'_>, value: &str) -> R<()> {
    let client_id = field_text(ctx.item, "client_id").ok_or(RotationError::Param("client_id"))?;
    for attempt in 0..AZURE_VERIFY_ATTEMPTS {
        if attempt > 0 {
            ctx.http.pause(AZURE_VERIFY_PAUSE_MS * u64::from(attempt));
        }
        match azure_token(ctx, Step::Verify, &client_id, value)? {
            Ok(_) => return Ok(()),
            Err(400 | 401) => continue,
            Err(status) => return Err(RotationError::Provider(Step::Verify, status)),
        }
    }
    Err(RotationError::VerifyFailed)
}

// GitHub App: installation access tokens minted with the App's JWT.

fn github(method: Method, path: &str) -> HttpRequest {
    HttpRequest::new(method, format!("{GITHUB}{path}"))
        .header("accept", "application/vnd.github+json")
        .header("x-github-api-version", "2022-11-28")
        .header("user-agent", "cleon-rotation")
}

#[derive(Deserialize)]
struct GithubToken {
    token: Zeroizing<String>,
    expires_at: Option<String>,
}

fn github_app_issue(ctx: &Ctx<'_>) -> R<Issued> {
    let installation = path_param(ctx, "installation_id")?;
    let app_id = admin_field(ctx, "client_id")?;
    let pem = admin_field(ctx, "secret")?;
    let jwt = app_jwt(&app_id, &pem, ctx.now.unix_timestamp())?;
    let req = github(
        Method::Post,
        &format!("/app/installations/{installation}/access_tokens"),
    )
    .bearer(&jwt);
    let resp = send(ctx, Step::Issue, req)?;
    expect_ok(Step::Issue, &resp)?;
    let t: GithubToken = resp.parse().ok_or(RotationError::Malformed(Step::Issue))?;
    if t.token.is_empty() {
        return Err(RotationError::Malformed(Step::Issue));
    }
    Ok(Issued {
        value: t.token,
        key_id: None,
        expires_on: t.expires_at.as_deref().and_then(date_prefix),
    })
}

/// RS256 JWT of a GitHub App: issued a minute in the past (clock skew),
/// valid nine minutes, as GitHub documents.
pub(crate) fn app_jwt(app_id: &str, pem: &str, now: i64) -> R<Zeroizing<String>> {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RsaKeyPair};

    let der = pem_der(pem).ok_or(RotationError::AdminField("secret"))?;
    let key = RsaKeyPair::from_der(&der)
        .or_else(|_| RsaKeyPair::from_pkcs8(&der))
        .map_err(|_| RotationError::AdminField("secret"))?;
    let header = BASE64URL_NOPAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = serde_json::json!({ "iat": now - 60, "exp": now + 540, "iss": app_id.trim() });
    let payload = BASE64URL_NOPAD.encode(claims.to_string().as_bytes());
    let signing_input = format!("{header}.{payload}");
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signing_input.as_bytes(),
        &mut sig,
    )
    .map_err(|_| RotationError::AdminField("secret"))?;
    Ok(Zeroizing::new(format!(
        "{signing_input}.{}",
        BASE64URL_NOPAD.encode(&sig)
    )))
}

/// DER bytes of the first PEM block.
fn pem_der(pem: &str) -> Option<Zeroizing<Vec<u8>>> {
    let start = pem.find("-----BEGIN ")?;
    let rest = pem.get(start..)?;
    let body_start = rest.find('\n')? + 1;
    let body_end = rest.find("-----END ")?;
    let b64: Zeroizing<String> = Zeroizing::new(
        rest.get(body_start..body_end)?
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
    );
    BASE64.decode(b64.as_bytes()).ok().map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::{KeyPair, KeySize};
    use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

    #[test]
    fn github_app_jwt_verifies() {
        let key = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = key.as_der().unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64.encode(der.as_ref())
        );
        let jwt = app_jwt("12345", &pem, 1_800_000_000).unwrap();
        let mut parts = jwt.rsplitn(2, '.');
        let sig = BASE64URL_NOPAD
            .decode(parts.next().unwrap().as_bytes())
            .unwrap();
        let input = parts.next().unwrap();
        let pk = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key.public_key().as_ref());
        pk.verify(input.as_bytes(), &sig).unwrap();
        let payload = input.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(payload.as_bytes()).unwrap()).unwrap();
        assert_eq!(claims["iss"], "12345");
        assert_eq!(claims["iat"], 1_800_000_000 - 60);
        assert_eq!(claims["exp"], 1_800_000_000 + 540);
        assert_eq!(
            app_jwt("1", "not a pem", 0).unwrap_err(),
            RotationError::AdminField("secret")
        );
    }

    #[test]
    fn dates() {
        use time::macros::date;
        assert_eq!(
            date_prefix("2026-12-29 00:00:00 UTC"),
            Some(date!(2026 - 12 - 29))
        );
        assert_eq!(
            date_prefix("2027-03-01T10:00:00Z"),
            Some(date!(2027 - 03 - 01))
        );
        assert_eq!(date_prefix("garbage"), None);
        assert_eq!(iso_midnight(date!(2027 - 01 - 05)), "2027-01-05T00:00:00Z");
    }
}
