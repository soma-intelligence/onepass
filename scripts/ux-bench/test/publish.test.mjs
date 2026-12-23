import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, copyFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { run } from "../publish.mjs";
import { fingerprint } from "../lib/findings.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const png = path.join(here, "fixtures", "run", "shots", "ok.png");
const mk = (over = {}) => ({
  source: "explore", platform: "ios", screen: "home", element: "rx.home.search",
  category: "ux", severity: "minor", title: "Search field loses its text after a lock",
  observed: "The field is empty after unlocking.", expected: "The query comes back.",
  steps: ["Open Cleon", "Lock", "Unlock"], persona: "P3", intent: "find my bank login",
  evidence: ["shots/ok.png"],
  env: { sha: "abc1234", device: "Cleon (iPhone 17 Pro)", os: "iOS 27.2", theme: "dark", text_size: "L", locale: "en" },
  ...over,
});

function setup(findings) {
  const dir = path.join(mkdtempSync(path.join(os.tmpdir(), "uxb-")), "2026-12-19-run1");
  mkdirSync(path.join(dir, "shots"), { recursive: true });
  copyFileSync(png, path.join(dir, "shots", "ok.png"));
  writeFileSync(path.join(dir, "to-publish.json"), JSON.stringify(findings));
  writeFileSync(path.join(dir, "run.json"), JSON.stringify({ started: "2026-12-19T10:00:00Z" }));
  return dir;
}

// Fake exec: records every call and serves canned output for git and gh.
function fake({ issues = [], authFails = false, failCreateAt = null, parent = null } = {}) {
  const calls = [];
  let creates = 0;
  const exec = (cmd, args = [], opts = {}) => {
    calls.push({ cmd, args, env: opts.env });
    const a = args.join(" ");
    if (cmd === "gh") {
      if (a.startsWith("auth status")) { if (authFails) throw new Error("not logged in"); return ""; }
      if (a.includes("issue list")) return JSON.stringify(issues);
      if (a.includes("label create")) return "";
      if (a.includes("issue create")) {
        creates += 1;
        if (failCreateAt === creates) throw new Error("boom");
        return `https://github.com/soma-intelligence/onepass/issues/${100 + creates}\n`;
      }
      if (a.includes("issue comment")) return "";
    }
    if (cmd === "git") {
      if (args[0] === "rev-parse" && args[1] === "--show-toplevel") return "/repo\n";
      if (args[0] === "rev-parse") { if (parent) return parent + "\n"; throw new Error("no origin/ux-bench-assets"); }
      if (args[0] === "hash-object") return "blob1\n";
      if (args[0] === "write-tree") return "tree1\n";
      if (args[0] === "commit-tree") return "c0ffee1234567890\n";
      return "";
    }
    return "";
  };
  return { exec, calls, gh: (p) => calls.filter((c) => c.cmd === "gh" && c.args.join(" ").includes(p)) };
}

const two = () => [mk(), mk({ title: "Second distinct problem here", element: "rx.home.other" })];

test("dry run creates nothing", async () => {
  const dir = setup(two());
  const f = fake();
  const code = await run(["--run", dir, "--dry-run"], { exec: f.exec });
  assert.equal(code, 0);
  assert.equal(f.calls.filter((c) => c.cmd === "gh").length, 0);
  assert.equal(f.calls.filter((c) => c.cmd === "git" && c.args[0] === "push").length, 0);
  assert.equal(readdirSync(path.join(dir, "drafts")).length, 2);
});

test("security findings never reach gh", async () => {
  const dir = setup([mk(), mk({ category: "security", title: "Leak of things", element: "rx.x", evidence: ["shots/sec.png"] }),
    mk({ title: "Token shown in plain text", element: "rx.y", evidence: ["shots/sec.png"] })]);
  copyFileSync(png, path.join(dir, "shots", "sec.png"));
  const f = fake();
  assert.equal(await run(["--run", dir], { exec: f.exec }), 0);
  const sec = readFileSync(path.join(dir, "security.md"), "utf8");
  assert.match(sec, /Leak of things/);
  assert.match(sec, /plain text/);
  const sent = JSON.stringify(f.calls.map((c) => c.args));
  assert.ok(!sent.includes("Leak of things") && !sent.includes("plain text"));
  assert.equal(f.gh("issue create").length, 1);
});

test("rerun after partial failure", async () => {
  const dir = setup(two());
  const f1 = fake({ failCreateAt: 2 });
  assert.notEqual(await run(["--run", dir], { exec: f1.exec }), 0);
  const pub = JSON.parse(readFileSync(path.join(dir, "published.json"), "utf8"));
  assert.equal(pub.length, 1);
  const f2 = fake();
  assert.equal(await run(["--run", dir], { exec: f2.exec }), 0);
  assert.equal(f2.gh("issue create").length, 1);
  assert.equal(JSON.parse(readFileSync(path.join(dir, "published.json"), "utf8")).length, 2);
});

test("dedupe sees closed issues", async () => {
  const f0 = mk();
  const fp = fingerprint(f0);
  const dir = setup([f0]);
  const f = fake({ issues: [{ number: 7, state: "CLOSED", body: `x <!-- ux-bench:fp=${fp} run=old -->`, comments: [] }] });
  assert.equal(await run(["--run", dir], { exec: f.exec }), 0);
  const list = f.gh("issue list")[0].args.join(" ");
  assert.match(list, /--state all/); assert.match(list, /--limit 1000/); assert.match(list, /--label ux-bench/);
  const create = f.gh("issue create")[0].args;
  assert.ok(create.join(" ").includes("Reopens #7"));
  assert.ok(create.includes("regression"));
});

test("comment on open issue carries sha, platform, persona", async () => {
  const f0 = mk();
  const fp = fingerprint(f0);
  const dir = setup([f0]);
  const f = fake({ issues: [{ number: 9, state: "OPEN", body: `<!-- ux-bench:fp=${fp} run=old -->`, comments: [{ body: "older" }] }] });
  assert.equal(await run(["--run", dir], { exec: f.exec }), 0);
  assert.equal(f.gh("issue create").length, 0);
  const body = f.gh("issue comment")[0].args.join(" ");
  assert.match(body, /Seen again on 2026-12-19, abc1234/);
  assert.match(body, /Platform: ios\. Persona: P3\./);
  assert.match(body, /raw\.githubusercontent\.com\/soma-intelligence\/onepass\/c0ffee1234567890\/2026-12-19\//);
});

test("gh offline or not authenticated", async () => {
  const dir = setup(two());
  const f = fake({ authFails: true });
  assert.equal(await run(["--run", dir], { exec: f.exec }), 4);
  assert.equal(f.calls.filter((c) => c.cmd === "git").length, 0);
  assert.equal(readdirSync(path.join(dir, "drafts")).length, 2);
});

test("labels ensured once", async () => {
  const dir = setup(two());
  const f = fake();
  await run(["--run", dir], { exec: f.exec });
  const labels = f.gh("label create");
  assert.equal(labels.length, 2);
  for (const l of labels) assert.ok(l.args.includes("--force"));
  assert.ok(labels.some((l) => l.args.includes("ux-bench")) && labels.some((l) => l.args.includes("regression")));
});

test("assets pushed on temp index, never touching HEAD", async () => {
  const dir = setup([mk()]);
  const f = fake();
  await run(["--run", dir], { exec: f.exec });
  const git = f.calls.filter((c) => c.cmd === "git");
  assert.ok(git.some((c) => c.args[0] === "commit-tree" && c.args.includes("-S")));
  const push = git.find((c) => c.args[0] === "push");
  assert.deepEqual(push.args, ["push", "origin", "c0ffee1234567890:refs/heads/ux-bench-assets"]);
  assert.ok(git.filter((c) => ["read-tree", "update-index", "write-tree"].includes(c.args[0])).every((c) => c.env?.GIT_INDEX_FILE));
  assert.ok(!git.some((c) => ["checkout", "switch", "reset", "add", "commit"].includes(c.args[0])));
  assert.ok(existsSync(path.join(dir, "report.md")));
});

test("evidence shared with a security finding is never pushed or linked", async () => {
  const dir = setup([
    mk({ category: "security", title: "Leak of things", element: "rx.x", evidence: ["shots/shared.png"] }),
    mk({ evidence: ["shots/shared.png", "shots/ok.png"] }),
  ]);
  copyFileSync(png, path.join(dir, "shots", "shared.png"));
  const f = fake();
  assert.equal(await run(["--run", dir], { exec: f.exec }), 0);
  assert.ok(!JSON.stringify(f.calls.map((c) => c.args)).includes("shared.png"));
  assert.match(readFileSync(path.join(dir, "report.md"), "utf8"), /shared with a security finding/);
  assert.equal(f.gh("issue create").length, 1);
});

test("invalid security finding goes to security.md", async () => {
  const dir = setup([mk(), { category: "security", title: "Half-formed leak" }]);
  const f = fake();
  await run(["--run", dir], { exec: f.exec });
  assert.match(readFileSync(path.join(dir, "security.md"), "utf8"), /Half-formed leak[\s\S]*invalid/);
  assert.ok(!JSON.stringify(f.calls.map((c) => c.args)).includes("Half-formed"));
});

test("labels carry fixed color and description", async () => {
  const dir = setup([mk()]);
  const f = fake();
  await run(["--run", dir], { exec: f.exec });
  const l = f.gh("label create").map((c) => c.args.join(" "));
  assert.ok(l.some((a) => a.includes("ux-bench") && a.includes("--color 5319E7") && a.includes("Found by the Cleon UX bench")));
  assert.ok(l.some((a) => a.includes("regression") && a.includes("--color B60205") && a.includes("Came back after being closed")));
});

test("skipped findings push no assets", async () => {
  const f0 = mk();
  const dir = setup([f0]);
  const body = `<!-- ux-bench:fp=${fingerprint(f0)} run=old --> abc1234 ios P3`;
  const f = fake({ issues: [{ number: 3, state: "OPEN", body, comments: [] }] });
  assert.equal(await run(["--run", dir], { exec: f.exec }), 0);
  assert.equal(f.calls.filter((c) => c.cmd === "git").length, 0);
  assert.equal(f.gh("issue create").length + f.gh("issue comment").length, 0);
});

test("asset path keeps the relative evidence path; comment url is built", async () => {
  const f0 = mk({ evidence: ["shots/ok.png", "grid/ok.png"] });
  const dir = setup([f0]);
  mkdirSync(path.join(dir, "grid"));
  copyFileSync(png, path.join(dir, "grid", "ok.png"));
  const fp = fingerprint(f0);
  const f = fake({ parent: "parentsha", issues: [{ number: 9, state: "OPEN", body: `ux-bench:fp=${fp}`, comments: [] }] });
  assert.equal(await run(["--run", dir], { exec: f.exec }), 0);
  const git = f.calls.filter((c) => c.cmd === "git");
  const idx = git.filter((c) => c.args[0] === "update-index").map((c) => c.args[3]);
  assert.ok(idx.some((a) => a.endsWith(`2026-12-19/${fp}/shots/ok.png`)) && idx.some((a) => a.endsWith(`2026-12-19/${fp}/grid/ok.png`)));
  assert.ok(git.some((c) => c.args[0] === "read-tree" && c.args[1] === "parentsha" && c.env?.GIT_INDEX_FILE));
  assert.ok(git.some((c) => c.args[0] === "commit-tree" && c.args.join(" ").includes("-p parentsha")));
  assert.ok(git.filter((c) => c.args[0] !== "rev-parse" || c.args[1] !== "--show-toplevel").length > 0);
  const pub = JSON.parse(readFileSync(path.join(dir, "published.json"), "utf8"));
  assert.equal(pub[0].url, "https://github.com/soma-intelligence/onepass/issues/9");
});

test("malformed to-publish.json exits 1", async () => {
  const dir = setup([]);
  writeFileSync(path.join(dir, "to-publish.json"), "{nope");
  assert.equal(await run(["--run", dir], { exec: fake().exec, log: () => {} }), 1);
});

test("grid table in report.md, or grid: none", async () => {
  const dir = setup([]);
  await run(["--run", dir, "--dry-run"], { exec: fake().exec });
  assert.match(readFileSync(path.join(dir, "report.md"), "utf8"), /grid: none/);
  writeFileSync(path.join(dir, "grid.json"), JSON.stringify({ screens: [{ platform: "ios", screen: "home", scores: { U1: 2, U2: 1, S7: 1 } }] }));
  await run(["--run", dir, "--dry-run"], { exec: fake().exec });
  assert.match(readFileSync(path.join(dir, "report.md"), "utf8"), /\| ios \| home \| 4 \| U2, S7 \|/);
});
