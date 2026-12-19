#!/usr/bin/env node
// Publishes triaged findings as deduplicated GitHub issues (spec 6.4).
import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  validateFinding, fingerprint, isSecurity, checkEvidence, renderIssue, decide,
  isPng, resolveEvidence, imageLines,
} from "./lib/findings.mjs";
import { makeGh } from "./lib/gh.mjs";
import { pushAssets } from "./lib/assets.mjs";

const readJson = (p, d) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : d);
const REPO_URL = "https://github.com/soma-intelligence/onepass";

function runDate(runDir) {
  const started = readJson(path.join(runDir, "run.json"), {}).started;
  const m = /^\d{4}-\d{2}-\d{2}/.exec(started ?? "") ?? /^\d{4}-\d{2}-\d{2}/.exec(path.basename(runDir));
  return m ? m[0] : new Date().toISOString().slice(0, 10);
}

function commentBody(f, date, assetBase) {
  const imgs = imageLines(f, assetBase);
  const lines = [
    `Seen again on ${date}, ${f.env.sha}`,
    `Platform: ${f.platform}.${f.persona ? ` Persona: ${f.persona}.` : ""}`,
    ...imgs,
  ];
  return lines.join("\n");
}

function gridReport(runDir) {
  const p = path.join(runDir, "grid.json");
  if (!existsSync(p)) return ["grid: none"];
  let g;
  try {
    g = JSON.parse(readFileSync(p, "utf8"));
  } catch {
    return ["grid: unreadable grid.json"];
  }
  const rows = ["", "| platform | screen | total | lowest rules |", "|---|---|---|---|"];
  for (const s of g.screens ?? []) {
    const entries = Object.entries(s.scores ?? {});
    const total = entries.reduce((a, [, v]) => a + Number(v), 0);
    const min = entries.length ? Math.min(...entries.map(([, v]) => Number(v))) : 0;
    const low = entries.filter(([, v]) => Number(v) === min).map(([k]) => k).join(", ");
    rows.push(`| ${s.platform} | ${s.screen} | ${total} | ${low} |`);
  }
  return rows;
}

export async function run(argv, { exec = execFileSync, log = console.error } = {}) {
  const i = argv.indexOf("--run");
  if (i < 0 || !argv[i + 1]) {
    log("usage: publish.mjs --run <runDir> [--dry-run]");
    return 1;
  }
  const runDir = path.resolve(argv[i + 1]);
  const dry = argv.includes("--dry-run");
  const runId = path.basename(runDir);
  const date = runDate(runDir);
  let findings = null;
  try {
    findings = readJson(path.join(runDir, "to-publish.json"), null);
  } catch (e) {
    log(`to-publish.json is not valid JSON: ${e.message}`);
    return 1;
  }
  if (!Array.isArray(findings)) {
    log(`to-publish.json missing or not an array in ${runDir}`);
    return 1;
  }

  const dropped = [];
  const security = [];
  const ok = [];
  const seen = new Set();
  const bad = [];
  findings.forEach((f, idx) => {
    const errs = validateFinding(f);
    if (errs.length) {
      if (f && typeof f === "object" && isSecurity(f)) bad.push({ f, errs });
      else dropped.push(`finding #${idx}: invalid (${errs.join("; ")})`);
      return;
    }
    if (isSecurity(f)) return security.push(f);
    const reason = checkEvidence(f, runDir);
    if (reason) return dropped.push(`${f.title}: ${reason}`);
    const fp = fingerprint(f);
    if (seen.has(fp)) return dropped.push(`${f.title}: duplicate fingerprint ${fp} in this run`);
    seen.add(fp);
    ok.push(f);
  });

  // Evidence cited by a held-back finding is never pushed or linked.
  const secFiles = new Set();
  for (const f of [...security, ...bad.map((b) => b.f)]) {
    for (const e of Array.isArray(f.evidence) ? f.evidence : []) {
      const r = resolveEvidence(runDir, e);
      if (r) secFiles.add(r.abs);
    }
  }
  for (const f of ok) {
    const kept = f.evidence.filter((e) => {
      const r = resolveEvidence(runDir, e);
      return !(r && secFiles.has(r.abs));
    });
    if (kept.length !== f.evidence.length) {
      dropped.push(`${f.title}: evidence shared with a security finding removed (${f.evidence.filter((e) => !kept.includes(e)).join(", ")})`);
      f.evidence = kept;
    }
  }
  for (let k = ok.length - 1; k >= 0; k--) {
    if (ok[k].evidence.length === 0) {
      dropped.push(`${ok[k].title}: no evidence left, not published`);
      ok.splice(k, 1);
    }
  }

  if (security.length || bad.length) {
    const md = ["# Security findings (not published)", "",
      "Handle through SECURITY.md, never a public issue.", "",
      ...bad.map(({ f, errs }) => `## ${f.title ?? "(untitled)"}\n- invalid finding: ${errs.join("; ")}\n\n${JSON.stringify(f)}\n`),
      ...security.map((f) => `## ${f.title}\n- platform: ${f.platform}\n- screen: ${f.screen}\n- element: ${f.element}\n- fingerprint: ${fingerprint(f)}\n\n${f.observed}\n`)];
    writeFileSync(path.join(runDir, "security.md"), md.join("\n"));
  }

  // Drafts (always written, so a failed run can be published later).
  const draftsDir = path.join(runDir, "drafts");
  mkdirSync(draftsDir, { recursive: true });
  for (const f of ok) {
    const r = renderIssue(f, { runId, assetBase: `<assets-base>/${date}` });
    writeFileSync(path.join(draftsDir, `${fingerprint(f)}.md`),
      `# ${r.title}\n\nLabels: ${r.labels.join(", ")}\n\n${r.body}`);
  }

  const publishedPath = path.join(runDir, "published.json");
  const published = readJson(publishedPath, []);
  const report = [`\n## Publication ${new Date().toISOString()} (${runId})\n`];
  const finish = (code) => {
    appendFileSync(path.join(runDir, "report.md"), report.join("\n") + "\n");
    return code;
  };
  if (dropped.length) report.push("Dropped:", ...dropped.map((d) => `- ${d}`), "");
  report.push(`Security findings withheld: ${security.length + bad.length}`);
  const tally = (key) => {
    const c = {};
    for (const f of ok) c[f[key]] = (c[f[key]] ?? 0) + 1;
    return Object.entries(c).map(([k, v]) => `${k}=${v}`).join(", ") || "none";
  };
  report.push(`By source: ${tally("source")}`, `By platform: ${tally("platform")}`, `By category: ${tally("category")}`);

  report.push(...gridReport(runDir));
  if (dry) {
    report.push("Dry run: nothing pushed or created.");
    return finish(0);
  }

  const gh = makeGh(exec);
  try {
    gh.authStatus();
  } catch {
    log("gh is offline or not authenticated; drafts are in " + draftsDir);
    report.push("gh not authenticated: nothing published. Rerun the same command later.");
    return finish(4);
  }

  const publishedFps = new Set(published.map((p) => p.fingerprint));
  const todo = ok.filter((f) => !publishedFps.has(fingerprint(f)));
  try {
    const existing = gh.listIssues();
    const plan = todo.map((f) => ({ f, d: decide(f, existing, publishedFps) }));
    // decide() consults publishedFps, so duplicates inside todo were already removed above.
    const files = plan.filter((p) => p.d.action !== "skip")
      .flatMap(({ f }) => f.evidence.filter(isPng).map((p) => ({ fp: fingerprint(f), path: p })));
    const assetBase = files.length ? `${pushAssets(runDir, files, date, exec).base}/${date}` : `<assets-base>/${date}`;
    let labelsDone = false;
    for (const { f, d } of plan) {
      const fp = fingerprint(f);
      if (d.action === "skip") {
        report.push(`- skip ${fp}: ${d.reason}`);
        continue;
      }
      if (d.action === "comment") {
        gh.comment(d.issue, commentBody(f, date, assetBase));
        published.push({ fingerprint: fp, number: d.issue, url: `${REPO_URL}/issues/${d.issue}`, action: "commented" });
        report.push(`- commented #${d.issue}: ${f.title}`);
      } else {
        if (!labelsDone) {
          gh.ensureLabels(["ux-bench", "regression"]);
          labelsDone = true;
        }
        const r = gh.create(renderIssue(f, { runId, assetBase, regressionOf: d.regressionOf }));
        published.push({ fingerprint: fp, number: r.number, url: r.url, action: "created" });
        report.push(`- created #${r.number} ${r.url}: ${f.title}`);
      }
      publishedFps.add(fp);
      writeFileSync(publishedPath, JSON.stringify(published, null, 2));
    }
  } catch (e) {
    log(`publication stopped: ${e.message}`);
    report.push(`Publication stopped: ${e.message}. Rerun the same command to continue.`);
    return finish(1);
  }
  return finish(0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(await run(process.argv.slice(2)));
}
