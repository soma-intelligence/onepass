//! `onepass rotate`: rotation of API keys and other third-party secrets
//! (spec 2026-11-29-key-rotation-design.md). Never prints a secret value.

use std::io::Read;

use clap::{Args, Subcommand};
use onepass_core::Id;
use onepass_core::model::Item;
use onepass_core::repo::Repository;
use onepass_core::secret_rotation::{
    self, Http, HttpError, HttpRequest, HttpResponse, OldKey, Policy, ProviderKind, Revocation,
    RotationError,
};
use onepass_core::store::SqliteStore;
use onepass_core::vault::Vault;
use onepass_mailbox::{MailboxError, ProviderHttp};
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use super::item::find_item;
use crate::session::{CliError, Ctx, stored, with_session};

#[derive(Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct RotateArgs {
    #[command(subcommand)]
    cmd: Option<RotateCmd>,
    /// Item id, title, or onepass://vault/item.
    key: Option<String>,
    #[arg(long)]
    vault: Option<String>,
    /// Rotate every item due with an automatic provider and revoke the old
    /// versions whose grace period ended.
    #[arg(long, conflicts_with = "key")]
    due: bool,
    /// With --due: list what would happen, call no provider.
    #[arg(long, requires = "due")]
    dry_run: bool,
    /// Read the new value on stdin (assisted providers: GitHub PAT,
    /// Stripe, manual). Without it, a terminal is prompted.
    #[arg(long)]
    value_stdin: bool,
}

#[derive(Subcommand)]
enum RotateCmd {
    /// Set or change the rotation policy of an item.
    Set(SetArgs),
    /// Show the policy, the next date and the history (no value).
    Status {
        key: String,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Remove the policy (the history stays as a trace).
    Clear {
        key: String,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Record that you revoked an old version by hand at the provider.
    Revoked {
        key: String,
        /// History index, as `status` prints it.
        #[arg(long)]
        index: u32,
        #[arg(long)]
        vault: Option<String>,
    },
}

#[derive(Args)]
struct SetArgs {
    key: String,
    #[arg(long)]
    vault: Option<String>,
    /// github_pat, github_app, openai, stripe, azure or manual.
    #[arg(long)]
    provider: String,
    /// Item holding the provider admin access (id or title).
    #[arg(long)]
    admin: Option<String>,
    /// Rotation interval in days (0: on demand only).
    #[arg(long)]
    every: Option<u16>,
    /// Days of warning before expiry or rotation.
    #[arg(long)]
    warn: Option<u16>,
    /// Days the old value stays valid before revocation (0: at once).
    #[arg(long)]
    grace: Option<u16>,
    /// Field that rotates (default: key, or secret for azure).
    #[arg(long)]
    field: Option<String>,
    /// Provider id of the current key (OpenAI service account, Azure keyId).
    #[arg(long)]
    key_id: Option<String>,
    /// Provider parameter, repeatable: project_id=..., tenant_id=...,
    /// app_object_id=..., installation_id=..., verify_url=https://...
    #[arg(long = "param", value_name = "NAME=VALUE")]
    params: Vec<String>,
}

pub fn run(ctx: &Ctx, args: RotateArgs) -> Result<(), CliError> {
    match args.cmd {
        Some(RotateCmd::Set(a)) => set(ctx, a),
        Some(RotateCmd::Status { key, vault }) => status(ctx, &key, vault.as_deref()),
        Some(RotateCmd::Clear { key, vault }) => edit(ctx, &key, vault.as_deref(), |item| {
            Policy::clear(item);
            Ok(())
        }),
        Some(RotateCmd::Revoked { key, index, vault }) => {
            edit(ctx, &key, vault.as_deref(), |item| {
                if !secret_rotation::history(item)
                    .iter()
                    .any(|p| p.index == index)
                {
                    return Err(CliError::not_found(format!("no history entry {index}")));
                }
                secret_rotation::confirm_manual_revoke(item, index);
                Ok(())
            })
        }
        None if args.due => due(ctx, args.dry_run),
        None => match args.key {
            Some(key) => now(ctx, &key, args.vault.as_deref(), args.value_stdin),
            None => Err(CliError::usage("give an item, --due, or a subcommand")),
        },
    }
}

/// `key` may be `onepass://vault/item`.
fn split_key<'a>(key: &'a str, vault: Option<&'a str>) -> (Option<&'a str>, &'a str) {
    if let Some(rest) = key.strip_prefix("onepass://")
        && let Some((v, i)) = rest.trim_end_matches('/').split_once('/')
    {
        return (Some(v), i);
    }
    (vault, key)
}

/// The vault (taken out of the list) and the live item `key` names.
fn locate(
    repo: &mut Repository<SqliteStore>,
    key: &str,
    vault: Option<&str>,
) -> Result<(Vault, Item), CliError> {
    let mut vaults = super::vault::all(repo)?;
    let (vault, key) = split_key(key, vault);
    let (vi, item) = find_item(repo, &vaults, vault, key)?;
    Ok((vaults.swap_remove(vi), item))
}

fn by_id(repo: &mut Repository<SqliteStore>, id: Id) -> Result<Option<Item>, CliError> {
    for v in super::vault::all(repo)? {
        if let Some(i) = stored(repo.items(&v))?
            .into_iter()
            .find(|i| i.id == id && i.trashed_at.is_none())
        {
            return Ok(Some(i));
        }
    }
    Ok(None)
}

fn edit(
    ctx: &Ctx,
    key: &str,
    vault: Option<&str>,
    f: impl FnOnce(&mut Item) -> Result<(), CliError>,
) -> Result<(), CliError> {
    with_session(ctx, |repo| {
        let (v, mut item) = locate(repo, key, vault)?;
        f(&mut item)?;
        item.updated_at = OffsetDateTime::now_utc();
        stored(repo.save_item(&v, item))?;
        crate::out!("ok");
        Ok(())
    })
}

fn set(ctx: &Ctx, a: SetArgs) -> Result<(), CliError> {
    let provider = ProviderKind::parse(&a.provider)
        .ok_or_else(|| CliError::usage(format!("unknown provider '{}'", a.provider)))?;
    with_session(ctx, |repo| {
        let (v, mut item) = locate(repo, &a.key, a.vault.as_deref())?;
        let mut p = Policy::read(&item)
            .filter(|p| p.provider == provider)
            .unwrap_or_else(|| Policy::new(provider));
        if let Some(admin) = &a.admin {
            let (_, admin) = locate(repo, admin, None)?;
            if admin.id == item.id {
                return Err(CliError::usage(
                    "leave --admin out for an item that is its own admin",
                ));
            }
            p.admin = Some(admin.id);
        }
        if let Some(n) = a.every {
            p.interval_days = (n > 0).then_some(n);
        }
        if let Some(n) = a.warn {
            p.warn_days = n;
        }
        if let Some(n) = a.grace {
            p.grace_days = n;
        }
        if let Some(f) = a.field.as_deref().filter(|f| !f.trim().is_empty()) {
            p.field = f.trim().to_owned();
        }
        if let Some(k) = &a.key_id {
            p.key_id = Some(k.trim().to_owned()).filter(|k| !k.is_empty());
        }
        for kv in &a.params {
            let (k, val) = kv
                .split_once('=')
                .ok_or_else(|| CliError::usage(format!("--param wants NAME=VALUE, got '{kv}'")))?;
            p.params.insert(k.trim().to_owned(), val.trim().to_owned());
        }
        p.write(&mut item);
        item.updated_at = OffsetDateTime::now_utc();
        stored(repo.save_item(&v, item))?;
        let missing: Vec<&str> = provider
            .required_params()
            .iter()
            .copied()
            .filter(|n| p.param(n).is_none())
            .collect();
        if !missing.is_empty() {
            eprintln!(
                "warning: still missing --param {}",
                missing.join(", --param ")
            );
        }
        crate::out!("ok");
        Ok(())
    })
}

fn status(ctx: &Ctx, key: &str, vault: Option<&str>) -> Result<(), CliError> {
    with_session(ctx, |repo| {
        let (_, item) = locate(repo, key, vault)?;
        let today = OffsetDateTime::now_utc().date();
        let Some(s) = secret_rotation::state(&item, today) else {
            return Err(CliError::not_found("this item has no rotation policy"));
        };
        let date = |d: Option<time::Date>| d.map(|d| d.to_string()).unwrap_or_default();
        if ctx.json {
            let history: Vec<_> = s
                .history
                .iter()
                .map(|h| {
                    serde_json::json!({
                        "index": h.index,
                        "key_id": h.key_id,
                        "replaced_on": h.replaced_on.to_string(),
                        "revoke_after": h.revoke_after.to_string(),
                        "revocation": revocation(h.revocation),
                        "value_kept": h.has_value,
                    })
                })
                .collect();
            crate::out!(
                "{}",
                serde_json::json!({
                    "provider": s.policy.provider.id(),
                    "automatic": s.policy.provider.automatic(),
                    "every_days": s.policy.interval_days,
                    "warn_days": s.policy.warn_days,
                    "grace_days": s.policy.grace_days,
                    "last": date(s.policy.last),
                    "next_due": date(s.next_due),
                    "due": s.due,
                    "expires_on": date(s.expires_on),
                    "status": s.policy.status.as_text(),
                    "history": history,
                })
            );
        } else {
            crate::out!("provider    {}", s.policy.provider.id());
            crate::out!(
                "every       {}",
                s.policy
                    .interval_days
                    .map_or("on demand".into(), |d| format!("{d} days"))
            );
            crate::out!("last        {}", date(s.policy.last));
            crate::out!(
                "next        {}{}",
                date(s.next_due),
                if s.due { " (due)" } else { "" }
            );
            crate::out!("expires     {}", date(s.expires_on));
            crate::out!("status      {}", s.policy.status.as_text());
            for h in &s.history {
                crate::out!(
                    "#{} replaced {} revoke after {} {}",
                    h.index,
                    h.replaced_on,
                    h.revoke_after,
                    revocation(h.revocation)
                );
            }
        }
        Ok(())
    })
}

fn revocation(r: Revocation) -> &'static str {
    match r {
        Revocation::Pending => "pending",
        Revocation::Revoked => "revoked",
        Revocation::Manual => "manual",
    }
}

fn read_value(from_stdin: bool) -> Result<Zeroizing<String>, CliError> {
    if from_stdin {
        let mut s = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|_| CliError::usage("could not read the new value on stdin"))?;
        return Ok(Zeroizing::new(s.trim().to_owned()));
    }
    if !crate::session::can_prompt() {
        return Err(CliError::usage(
            "this provider needs the new value: pass --value-stdin",
        ));
    }
    crate::session::read_password("New value (create it at the provider first): ")
}

fn now(ctx: &Ctx, key: &str, vault: Option<&str>, value_stdin: bool) -> Result<(), CliError> {
    with_session(ctx, |repo| {
        let (v, mut item) = locate(repo, key, vault)?;
        let pol = Policy::read(&item).ok_or_else(|| {
            CliError::not_found("this item has no rotation policy (onepass rotate set)")
        })?;
        let supplied = if pol.provider.automatic() {
            None
        } else {
            Some(read_value(value_stdin)?)
        };
        let admin = match pol.admin {
            Some(id) => {
                Some(by_id(repo, id)?.ok_or_else(|| rotation_error(RotationError::AdminMissing))?)
            }
            None => None,
        };
        let http = CliHttp::new()?;
        let mut save = |i: &Item| repo.save_item(&v, i.clone());
        let report = secret_rotation::rotate(
            &mut item,
            admin.as_ref(),
            &http,
            OffsetDateTime::now_utc(),
            supplied,
            &mut save,
        )
        .map_err(rotation_error)?;
        print_report(ctx, &item.title, &report)
    })
}

fn print_report(
    ctx: &Ctx,
    title: &str,
    r: &secret_rotation::RotationReport,
) -> Result<(), CliError> {
    let old = match r.old {
        OldKey::Revoked => "revoked".to_owned(),
        OldKey::Deferred(d) => format!("valid until {d}"),
        OldKey::Manual => "revoke it by hand at the provider".to_owned(),
        OldKey::None => "none".to_owned(),
        OldKey::RevokeFailed => "revocation failed, retried by --due".to_owned(),
    };
    if ctx.json {
        crate::out!(
            "{}",
            serde_json::json!({
                "item": r.item_id.to_string(),
                "provider": r.provider.id(),
                "rotated_on": r.rotated_on.to_string(),
                "expires_on": r.expires_on.map(|d| d.to_string()),
                "next_due": r.next_due.map(|d| d.to_string()),
                "old": old,
            })
        );
    } else {
        crate::out!("rotated {title} ({}); old key: {old}", r.provider.id());
        if r.old == OldKey::Manual
            && let Some(url) = r.provider.console_url()
        {
            crate::out!("console: {url}");
        }
    }
    Ok(())
}

fn due(ctx: &Ctx, dry_run: bool) -> Result<(), CliError> {
    with_session(ctx, |repo| {
        let vaults = super::vault::all(repo)?;
        let mut all: Vec<(usize, Item)> = Vec::new();
        for (vi, v) in vaults.iter().enumerate() {
            for i in stored(repo.items(v))? {
                all.push((vi, i));
            }
        }
        let now = OffsetDateTime::now_utc();
        let due = secret_rotation::due_items(all.iter().map(|(_, i)| i), now.date());
        for id in &due.assisted {
            if let Some((_, i)) = all.iter().find(|(_, i)| i.id == *id) {
                eprintln!(
                    "needs you: {} (create the new key, then onepass rotate '{}')",
                    i.title, i.id
                );
            }
        }
        if dry_run {
            for (label, ids) in [("rotate", &due.rotate), ("revoke", &due.revoke)] {
                for id in ids {
                    if let Some((_, i)) = all.iter().find(|(_, i)| i.id == *id) {
                        crate::out!("{label} {}", i.title);
                    }
                }
            }
            return Ok(());
        }
        let http = CliHttp::new()?;
        let mut failures = 0u32;
        for id in due.rotate.iter().chain(due.revoke.iter()) {
            // Reload: a rotation earlier in this pass may have saved it.
            let Some((vi, mut item)) = reload(repo, &vaults, *id)? else {
                continue;
            };
            let v = &vaults[vi];
            let admin = match Policy::read(&item).and_then(|p| p.admin) {
                Some(a) => by_id(repo, a)?,
                None => None,
            };
            let mut save = |i: &Item| repo.save_item(v, i.clone());
            let result = if due.rotate.contains(id)
                && secret_rotation::state(&item, now.date()).is_some_and(|s| s.due)
            {
                secret_rotation::rotate(&mut item, admin.as_ref(), &http, now, None, &mut save)
                    .map_err(CliError::usage)
                    .and_then(|r| print_report(ctx, &item.title, &r))
            } else {
                secret_rotation::revoke_due(&mut item, admin.as_ref(), &http, now, &mut save)
                    .map_err(CliError::usage)
                    .and_then(|s| {
                        crate::out!(
                            "{}: {} revoked, {} by hand, {} failed",
                            item.title,
                            s.revoked,
                            s.manual,
                            s.failed
                        );
                        Ok(())
                    })
            };
            if let Err(e) = result {
                failures += 1;
                eprintln!("{}: {}", item.title, e.msg);
            }
        }
        if failures > 0 {
            return Err(CliError::usage(format!("{failures} item(s) failed")));
        }
        Ok(())
    })
}

fn reload(
    repo: &mut Repository<SqliteStore>,
    vaults: &[Vault],
    id: Id,
) -> Result<Option<(usize, Item)>, CliError> {
    for (vi, v) in vaults.iter().enumerate() {
        if let Some(i) = stored(repo.items(v))?.into_iter().find(|i| i.id == id) {
            return Ok(Some((vi, i)));
        }
    }
    Ok(None)
}

fn rotation_error(e: RotationError) -> CliError {
    match e {
        RotationError::NoPolicy | RotationError::AdminMissing => CliError::not_found(e),
        _ => CliError::usage(e),
    }
}

/// The real transport: HTTPS through the mailbox's TLS 1.3 agent.
pub(crate) struct CliHttp(ProviderHttp);

impl CliHttp {
    pub(crate) fn new() -> Result<CliHttp, CliError> {
        ProviderHttp::new()
            .map(CliHttp)
            .map_err(|_| CliError::usage("could not set up HTTPS"))
    }
}

impl Http for CliHttp {
    fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        let mut headers: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(n, v)| (n.clone(), v.as_str().to_owned()))
            .collect();
        let result = self
            .0
            .send(req.method.as_str(), &req.url, &headers, &req.body);
        // Erase the copies of the header values (bearer tokens).
        for (_, v) in &mut headers {
            v.zeroize();
        }
        match result {
            Ok(r) => Ok(HttpResponse {
                status: r.status,
                headers: r.headers,
                body: Zeroizing::new(r.body),
            }),
            Err(MailboxError::Offline) => Err(HttpError::Offline),
            Err(MailboxError::Tls(_)) => Err(HttpError::Tls),
            Err(MailboxError::Malformed("response size")) => Err(HttpError::TooLarge),
            Err(_) => Err(HttpError::Refused),
        }
    }

    fn pause(&self, millis: u64) {
        std::thread::sleep(std::time::Duration::from_millis(millis));
    }
}
