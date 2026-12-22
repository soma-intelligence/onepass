//! `onepass`: development CLI over `onepass-core` (milestone 1).
//!
//! Dev mode: every command that touches the data directory says so on
//! stderr. The Secret Key lives in the secret store of the system (macOS
//! login keychain, Secret Service on Linux), never in `device.bin` unless
//! `--insecure-file-secret-key` says so.
//! Exit codes: 0 success, 1 usage error, 2 wrong password, 3 integrity
//! error, 4 not found, 5 concurrent write (nothing was saved, retry).
//! Commands that open the data directory hold its lock (`<data-dir>/lock`)
//! for their whole run, except the long-running `onepass mcp` and
//! `onepass ssh-agent`, which hold it for each request only (the rest of
//! the CLI stays usable meanwhile).
//! So 5 only comes from a writer that bypasses the lock.

mod commands;
mod parent;
mod screen;
mod secret_store;
mod session;
mod signer;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use commands::backup::BackupCmd;
use commands::export::ExportArgs;
use commands::generate::GenerateArgs;
use commands::import::ImportArgs;
use commands::item::ItemCmd;
use commands::mcp::McpCmd;
use commands::ssh_agent::SshAgentArgs;
use commands::ssh_key::SshKeyCmd;
use commands::transfer::TransferCmd;
use commands::travel::TravelCmd;
use commands::vault::VaultCmd;
use commands::watchtower::WatchtowerArgs;
use commands::wifi::WifiCmd;
use session::{CliError, Ctx};

#[derive(Parser)]
#[command(
    name = "onepass",
    version,
    about = "OnePass development CLI (dev mode)"
)]
struct Cli {
    /// Data directory (default: ~/.onepass-dev).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Print JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    /// Keep the Secret Key in clear in <data-dir>/device.bin instead of the
    /// system secret store (for machines without one). Anyone who reads
    /// that file then needs only the password.
    #[arg(long, global = true)]
    insecure_file_secret_key: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the account of this data directory.
    #[command(subcommand)]
    Account(AccountCmd),
    /// List and create vaults.
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Work with items.
    #[command(subcommand)]
    Item(ItemCmd),
    /// Print a secret by reference: onepass://vault/item/[section/]field.
    Read { reference: String },
    /// Generate a password, passphrase or PIN (no account needed).
    Generate(GenerateArgs),
    /// Open a Cleon transfer link read on standard input (no account needed).
    #[command(subcommand)]
    Transfer(TransferCmd),
    /// Print the current one-time code of an item.
    Totp {
        /// Item id or title.
        key: String,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Import another manager's export, a OnePass archive or keychain Wi-Fi.
    Import(ImportArgs),
    /// Export items to an encrypted archive or, with --plaintext, a CSV.
    Export(ExportArgs),
    /// Check passwords and sites: breaches, reuse, strength, 2FA, expiry.
    Watchtower(WatchtowerArgs),
    /// Create, restore or inspect a signed account backup.
    #[command(subcommand)]
    Backup(BackupCmd),
    /// MCP server over stdio (password on /dev/tty), its policy and audit log.
    /// Policy changes apply on the next server start.
    Mcp(McpCmd),
    /// SSH Key items: generate, import, public key, host bookmarks and an
    /// OpenSSH client config.
    #[command(subcommand)]
    SshKey(SshKeyCmd),
    /// SSH agent over a Unix socket, serving the vault's agent keys behind
    /// approval (password on /dev/tty). Prints SSH_AUTH_SOCK on stderr;
    /// SIGINT or SIGTERM stop it and remove the socket.
    SshAgent(SshAgentArgs),
    /// Travel Mode: hide the vaults without travel-safe while crossing a
    /// border, bring them back verified. The upstream is a SQLite file
    /// (development stand-in for the sync).
    #[command(subcommand)]
    Travel(TravelCmd),
    /// Wi-Fi of the vault on Windows and Linux: sync, import, and a login
    /// agent that keeps both in step on its own.
    #[command(subcommand)]
    Wifi(WifiCmd),
    /// Guarded Kit: realms that count wrong passwords, so a stolen
    /// Emergency Kit is not enough to guess the password offline.
    #[command(subcommand)]
    Guard(commands::guard::GuardCmd),
    /// Rotate API keys and other third-party secrets (GitHub, OpenAI,
    /// Stripe, Azure, manual): one item, everything due (--due), or the
    /// policy (set, status, clear, revoked). Never prints a value.
    Rotate(commands::rotate::RotateArgs),
    /// Ask the owner to approve an action outside the vault on their Mac or
    /// iPhone (hooks: git pre-push, Claude Code). Runs Cleon's relay:
    /// --action <text> [--detail L=V]... [--reason <text>] [--timeout <s>].
    /// Exit 0 approved, 1 refused, 2 no answer, 3 refused by Cleon, 69 Cleon
    /// unreachable.
    #[command(disable_help_flag = true)]
    Approve {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Create the account and show its Secret Key once.
    Create,
    /// List the devices this device trusts.
    Devices,
    /// Rotate every key of the account. Writes a new Emergency Kit (the new
    /// Secret Key goes only there) and prints the rotation code.
    RotateKeys(commands::account::RotateArgs),
    /// Remove a device: rotate every key of the account without it.
    RemoveDevice(commands::account::RemoveArgs),
    /// "Ce n'etait pas moi": answer a key rotation this device did not make
    /// (master password; the Secret Key comes from this device).
    NotMe,
}

fn default_data_dir() -> Result<PathBuf, CliError> {
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".onepass-dev"))
        .ok_or_else(|| CliError::usage("HOME is not set; pass --data-dir"))
}

fn run(cli: Cli) -> Result<(), CliError> {
    // `generate` and `backup inspect` need no data directory: no banner,
    // no directory, no password.
    let detached = Ctx {
        data_dir: PathBuf::new(),
        json: cli.json,
        secrets: std::sync::Arc::new(secret_store::NoStore::new("no data directory")),
        insecure_file_key: false,
    };
    let command = match cli.command {
        Command::Generate(args) => return commands::generate::run(&detached, args),
        Command::Transfer(c) => return commands::transfer::run(&detached, c),
        // No data directory, no banner: the relay asks the app.
        Command::Approve { args } => {
            let code = commands::approve::exec(&args);
            return Err(CliError {
                code: i32::from(code),
                msg: "approval failed".into(),
            });
        }
        Command::Backup(BackupCmd::Inspect { file }) => {
            return commands::backup::inspect(&detached, &file);
        }
        other => other,
    };
    let ctx = Ctx {
        data_dir: match cli.data_dir {
            Some(d) => d,
            None => default_data_dir()?,
        },
        json: cli.json,
        secrets: secret_store::system()?,
        insecure_file_key: cli.insecure_file_secret_key,
    };
    ctx.banner();
    match command {
        Command::Account(AccountCmd::Create) => commands::account::create(&ctx),
        Command::Account(AccountCmd::Devices) => commands::account::devices(&ctx),
        Command::Account(AccountCmd::RotateKeys(a)) => commands::account::rotate_keys(&ctx, a),
        Command::Account(AccountCmd::RemoveDevice(a)) => commands::account::remove_device(&ctx, a),
        Command::Account(AccountCmd::NotMe) => commands::account::not_me(&ctx),
        Command::Vault(c) => commands::vault::run(&ctx, c),
        Command::Item(c) => commands::item::run(&ctx, c),
        Command::Read { reference } => commands::read::run(&ctx, &reference),
        Command::Totp { key, vault } => commands::totp::run(&ctx, &key, vault.as_deref()),
        Command::Import(a) => commands::import::run(&ctx, a),
        Command::Export(a) => commands::export::run(&ctx, a),
        Command::Watchtower(a) => commands::watchtower::run(&ctx, a),
        Command::Backup(c) => commands::backup::run(&ctx, c),
        Command::Mcp(c) => commands::mcp::run(&ctx, c),
        Command::SshKey(c) => commands::ssh_key::run(&ctx, c),
        Command::SshAgent(a) => commands::ssh_agent::run(&ctx, a),
        Command::Travel(c) => commands::travel::run(&ctx, c),
        Command::Wifi(c) => commands::wifi::run(&ctx, c),
        Command::Guard(c) => commands::guard::run(&ctx, c),
        Command::Rotate(a) => commands::rotate::run(&ctx, a),
        Command::Generate(_) | Command::Transfer(_) | Command::Approve { .. } => {
            unreachable!("handled above")
        }
    }
}

fn main() -> ExitCode {
    // `onepass approve`: straight to the relay, its exit code untouched.
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    if raw.first().is_some_and(|a| a == "approve") {
        return ExitCode::from(commands::approve::exec(&raw[1..]));
    }
    // clap exits with 2 on a bad command line; 2 means wrong password here.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let code = if e.use_stderr() { 1 } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        // Stdout closed by its reader: stop without a word.
        Err(e) if e.code == 0 => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e.msg);
            ExitCode::from(u8::try_from(e.code).unwrap_or(1))
        }
    }
}
