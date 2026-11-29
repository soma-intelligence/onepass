//! End-to-end tests of `onepass rotate` (OP-26). Only the `manual`
//! provider without a verification URL runs a full rotation here: it makes
//! no network call. Provider calls are covered by the core tests over the
//! scripted HTTP. Every value is fake.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use assert_cmd::Command;
use serde_json::Value;

const SECRET_STORE: &str = concat!("dir:", env!("CARGO_TARGET_TMPDIR"), "/secret-store");
const PASSWORD: &str = "correct horse battery";

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn onepass(dir: &Path) -> Command {
    let mut c = Command::cargo_bin("onepass").unwrap();
    c.env("ONEPASS_DEV_ALLOW_ENV_PASSWORD", "1")
        .env("ONEPASS_PASSWORD", PASSWORD)
        .env("ONEPASS_DEV_FAST_KDF", "1")
        .env("ONEPASS_DEV_SECRET_STORE", SECRET_STORE)
        .env_remove("ONEPASS_DEV_FAKE_EXEC_DIR")
        .arg("--data-dir")
        .arg(dir);
    c
}

fn run_in(dir: &Path, args: &[&str], stdin: Option<&str>) -> Out {
    let mut c = onepass(dir);
    c.args(args);
    if let Some(s) = stdin {
        c.write_stdin(s);
    }
    let o = c.output().unwrap();
    Out {
        code: o.status.code().unwrap(),
        stdout: String::from_utf8(o.stdout).unwrap(),
        stderr: String::from_utf8(o.stderr).unwrap(),
    }
}

fn run(dir: &Path, args: &[&str]) -> Out {
    run_in(dir, args, None)
}

fn ok(out: Out) -> Out {
    assert_eq!(
        out.code, 0,
        "stdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
    out
}

fn json(out: Out) -> Value {
    serde_json::from_str(&ok(out).stdout).unwrap()
}

fn template() -> &'static PathBuf {
    static T: OnceLock<PathBuf> = OnceLock::new();
    T.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rotate-template-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ok(run(&dir, &["account", "create"]));
        dir
    })
}

fn fresh() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    for entry in fs::read_dir(template()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), tmp.path().join(entry.file_name())).unwrap();
        }
    }
    tmp
}

fn with_key(dir: &Path, title: &str, value: &str) {
    ok(run_in(
        dir,
        &[
            "item",
            "create",
            "api-credential",
            "--title",
            title,
            "--field",
            "service=Example",
            "--field-stdin",
            "key",
        ],
        Some(&format!("{value}\n")),
    ));
}

#[test]
fn manual_rotation_end_to_end() {
    let tmp = fresh();
    let d = tmp.path();
    with_key(d, "Deploy key", "FAKE-OLD-0001");

    // No policy yet.
    assert_eq!(run(d, &["rotate", "Deploy key", "--value-stdin"]).code, 4);

    ok(run(
        d,
        &[
            "rotate",
            "set",
            "Deploy key",
            "--provider",
            "manual",
            "--every",
            "30",
            "--grace",
            "0",
            "--warn",
            "5",
        ],
    ));
    let s = json(run(d, &["--json", "rotate", "status", "Deploy key"]));
    assert_eq!(s["provider"], "manual");
    assert_eq!(s["every_days"], 30);
    assert_eq!(s["warn_days"], 5);
    assert_eq!(s["due"], false);
    assert!(s["history"].as_array().unwrap().is_empty());

    // Same value again: refused, nothing changes.
    let same = run_in(
        d,
        &["rotate", "Deploy key", "--value-stdin"],
        Some("FAKE-OLD-0001\n"),
    );
    assert_eq!(same.code, 1, "{}", same.stderr);

    let out = ok(run_in(
        d,
        &[
            "--json",
            "rotate",
            "onepass://Personnel/Deploy key",
            "--value-stdin",
        ],
        Some("FAKE-NEW-0002\n"),
    ));
    assert!(!out.stdout.contains("FAKE-"), "{}", out.stdout);
    assert!(!out.stderr.contains("FAKE-"), "{}", out.stderr);
    let r: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(r["provider"], "manual");
    assert_eq!(r["old"], "revoke it by hand at the provider");

    let read = ok(run(d, &["read", "onepass://Personnel/Deploy key/key"]));
    assert_eq!(read.stdout.trim(), "FAKE-NEW-0002");

    let s = json(run(d, &["--json", "rotate", "status", "Deploy key"]));
    assert!(!s.to_string().contains("FAKE-"));
    assert_eq!(s["status"], "manual_revoke");
    let h = &s["history"][0];
    assert_eq!(h["revocation"], "manual");
    assert_eq!(h["value_kept"], true);

    ok(run(d, &["rotate", "revoked", "Deploy key", "--index", "1"]));
    let s = json(run(d, &["--json", "rotate", "status", "Deploy key"]));
    assert_eq!(s["status"], "ok");
    assert_eq!(s["history"][0]["value_kept"], false);
    assert_eq!(
        run(d, &["rotate", "revoked", "Deploy key", "--index", "9"]).code,
        4
    );

    ok(run(d, &["rotate", "clear", "Deploy key"]));
    assert_eq!(run(d, &["rotate", "status", "Deploy key"]).code, 4);
}

#[test]
fn assisted_needs_a_value_and_due_dry_run_calls_nothing() {
    let tmp = fresh();
    let d = tmp.path();
    with_key(d, "GitHub CI", "FAKE-PAT-0001");
    ok(run(
        d,
        &[
            "rotate",
            "set",
            "GitHub CI",
            "--provider",
            "github_pat",
            "--every",
            "90",
        ],
    ));
    // No terminal, no --value-stdin: refused before any network call.
    let out = run(d, &["rotate", "GitHub CI"]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("--value-stdin"), "{}", out.stderr);

    let out = run(d, &["rotate", "set", "GitHub CI", "--provider", "nope"]);
    assert_eq!(out.code, 1);

    with_key(d, "OpenAI", "FAKE-OAI-0001");
    let out = ok(run(d, &["rotate", "set", "OpenAI", "--provider", "openai"]));
    assert!(out.stderr.contains("project_id"), "{}", out.stderr);

    // Nothing is due yet: the dry run lists nothing and calls nothing.
    let out = ok(run(d, &["rotate", "--due", "--dry-run"]));
    assert_eq!(out.stdout.trim(), "");
    assert_eq!(run(d, &["rotate"]).code, 1);
}
