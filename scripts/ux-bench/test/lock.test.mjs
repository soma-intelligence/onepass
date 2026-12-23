import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync, readdirSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const SETUP = join(here, "..", "setup.sh");
const TEARDOWN = join(here, "..", "teardown.sh");

function env(build) {
  return { ...process.env, UX_BENCH_DRY: "1", UX_BENCH_BUILD_DIR: build };
}
function setup(build, platforms = "ios,mac,ext") {
  return spawnSync("bash", [SETUP, "--platforms", platforms], { env: env(build), encoding: "utf8" });
}
const lastLine = (s) => s.trim().split("\n").pop();

test("setup creates run dir, run.json and the lock holder", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  const r = setup(build);
  assert.equal(r.status, 0, r.stderr);
  const runDir = lastLine(r.stdout);
  for (const d of ["shots", "video", "drafts"]) assert.ok(existsSync(join(runDir, d)), d);
  const run = JSON.parse(readFileSync(join(runDir, "run.json"), "utf8"));
  assert.match(run.id, /^\d{4}-\d{2}-\d{2}-1$/);
  assert.deepEqual(run.platforms, ["ios", "mac", "ext"]);
  assert.equal(run.extPort, 47950);
  assert.equal(run.cleonUdid, "DFD80D8C-0B24-48E4-BF7E-69F3E173345C");
  assert.ok(run.macApp.includes("/mac/"));
  assert.ok(!Number.isNaN(Date.parse(run.started)));
  const holder = readFileSync(join(build, ".lock", "holder"), "utf8").trim();
  assert.equal(holder, `${run.id} ${run.started}`);
});

test("run id increments per run dir of the day; macApp null without mac", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  const a = setup(build, "ios");
  assert.equal(a.status, 0, a.stderr);
  assert.equal(spawnSync("bash", [TEARDOWN, lastLine(a.stdout)], { env: env(build) }).status, 0);
  const b = setup(build, "ios");
  const run = JSON.parse(readFileSync(join(lastLine(b.stdout), "run.json"), "utf8"));
  assert.match(run.id, /-2$/);
  assert.equal(run.macApp, null);
});

test("second setup while locked exits 3 and prints the holder", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  const a = setup(build);
  const run = JSON.parse(readFileSync(join(lastLine(a.stdout), "run.json"), "utf8"));
  const b = setup(build);
  assert.equal(b.status, 3);
  assert.ok((b.stdout + b.stderr).includes(run.id));
  assert.ok((b.stdout + b.stderr).includes(run.started));
});

test("a lock older than 6 hours is stale and removed", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  mkdirSync(join(build, ".lock"), { recursive: true });
  const old = new Date(Date.now() - 7 * 3600 * 1000).toISOString().replace(/\.\d+Z$/, "Z");
  writeFileSync(join(build, ".lock", "holder"), `2020-01-01-1 ${old}\n`);
  const r = setup(build);
  assert.equal(r.status, 0, r.stderr);
  const holder = readFileSync(join(build, ".lock", "holder"), "utf8");
  assert.ok(!holder.startsWith("2020-01-01-1"));
});

test("teardown removes the lock and is safe twice, even without run dir", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  const runDir = lastLine(setup(build).stdout);
  for (let i = 0; i < 2; i++) {
    const t = spawnSync("bash", [TEARDOWN, runDir], { env: env(build), encoding: "utf8" });
    assert.equal(t.status, 0, t.stderr);
  }
  assert.ok(!existsSync(join(build, ".lock")));
  const t = spawnSync("bash", [TEARDOWN, join(build, "nope")], { env: env(build), encoding: "utf8" });
  assert.equal(t.status, 0, t.stderr);
  assert.ok(readdirSync(build).length >= 1);
});

function envWith(build, extra) {
  return { ...env(build), ...extra };
}

test("a failed build is BLOCKED, dropped from run.json, and nothing is installed", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  const r = spawnSync("bash", [SETUP, "--platforms", "ios,ext"], {
    env: envWith(build, { UX_BENCH_FAKE_BUILD_FAIL: "ios" }),
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stderr);
  const runDir = lastLine(r.stdout);
  const report = readFileSync(join(runDir, "report.md"), "utf8");
  assert.match(report, /^BLOCKED ios: .*ios-build\.log/m);
  const run = JSON.parse(readFileSync(join(runDir, "run.json"), "utf8"));
  assert.deepEqual(run.platforms, ["ext"]);
  const log = readFileSync(join(runDir, "setup.log"), "utf8");
  assert.ok(log.includes("rm -rf"), "stale app removed before the build");
  assert.ok(!log.includes("simctl install"), "no install after a failed build");
  assert.ok(!log.includes("simctl uninstall"));
  assert.ok(log.includes("[ext]"), "other platforms still run");
});

test("a successful ios build installs after uninstalling", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  const r = setup(build, "ios");
  const log = readFileSync(join(lastLine(r.stdout), "setup.log"), "utf8");
  assert.ok(log.indexOf("simctl uninstall") < log.indexOf("simctl install"));
  assert.ok(log.indexOf("rm -rf") < log.indexOf("xcodebuild"));
});

test("teardown of run A leaves the lock of run B alone", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  const a = lastLine(setup(build, "ios").stdout);
  spawnSync("bash", [TEARDOWN, a], { env: env(build) });
  const b = lastLine(setup(build, "ios").stdout);
  const t = spawnSync("bash", [TEARDOWN, a], { env: env(build), encoding: "utf8" });
  assert.equal(t.status, 0);
  assert.match(t.stderr, /belongs to/);
  assert.ok(existsSync(join(build, ".lock", "holder")), "B keeps its lock");
  spawnSync("bash", [TEARDOWN, b], { env: env(build) });
  assert.ok(!existsSync(join(build, ".lock")));
});

test("an unparsable holder is stale only when the lock dir is old", () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  mkdirSync(join(build, ".lock"), { recursive: true });
  writeFileSync(join(build, ".lock", "holder"), "garbage\n");
  assert.equal(setup(build).status, 3, "fresh garbled lock is held");
  const old = new Date(Date.now() - 7 * 3600 * 1000);
  utimesSync(join(build, ".lock"), old, old);
  assert.equal(setup(build).status, 0, "old garbled lock is stale");
});

test("two setups racing on a stale lock: exactly one wins", async () => {
  const build = mkdtempSync(join(tmpdir(), "uxb-"));
  mkdirSync(join(build, ".lock"), { recursive: true });
  const old = new Date(Date.now() - 7 * 3600 * 1000).toISOString().replace(/\.\d+Z$/, "Z");
  writeFileSync(join(build, ".lock", "holder"), `2020-01-01-1 ${old}\n`);
  const run = () =>
    new Promise((res) => {
      const c = spawn("bash", [SETUP, "--platforms", "ios"], { env: env(build) });
      c.on("close", (code) => res(code));
    });
  const codes = await Promise.all([run(), run(), run()]);
  assert.equal(codes.filter((c) => c === 0).length, 1, JSON.stringify(codes));
  assert.ok(codes.every((c) => c === 0 || c === 3));
});
