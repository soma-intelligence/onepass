import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readFileSync, readdirSync } from "node:fs";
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
