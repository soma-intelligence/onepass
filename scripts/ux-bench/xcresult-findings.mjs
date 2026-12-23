#!/usr/bin/env node
// Turns the design pass results into findings of the Cleon UX bench.
//
//   xcresult-findings.mjs <bundle.xcresult> <cell> <runDir>
//       one "audit" finding per issue line of a failed accessibility audit test
//   xcresult-findings.mjs --dbdiff <report.json> <cell> <runDir>
//       one "dbdiff" finding per failing pair of the dbdiff report
//
// Findings are appended to <runDir>/findings.jsonl. Pure Node, no dependency.
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { validateFinding, checkEvidence } from "./lib/findings.mjs";

const SCREENS = { Item: "item.detail" };
const CAPTURE_SCREEN = { "item.detail": "password" };
const SCREEN_CAPTURE = { password: "item.detail" };
const LINE_RE = /^(.*?) \[(\w+) id="([^"]*)" label="(.*)"\]$/s;
const NO_ELEMENT_RE = /^(.*?) \[no element\]$/s;

// "testHomeAccessibilityAudit()" -> "home"; "testItemAccessibilityAudit()" -> "item.detail".
export function screenOf(testName) {
  const m = /^test(\w+?)AccessibilityAudit/.exec(testName);
  if (!m) return null;
  return SCREENS[m[1]] ?? m[1].replace(/([a-z])([A-Z])/g, "$1-$2").toLowerCase();
}

// One audit line "<compactDescription> [<elementType> id="<id>" label="<label>"]".
export function parseAuditLine(line) {
  const t = line.trim();
  const none = NO_ELEMENT_RE.exec(t);
  if (none) return { description: none[1].trim(), elementType: "", id: "", label: "" };
  const m = LINE_RE.exec(t);
  if (!m) return null;
  return { description: m[1].trim(), elementType: m[2], id: m[3], label: m[4] };
}

function* walk(nodes) {
  for (const n of nodes ?? []) {
    yield n;
    yield* walk(n.children);
  }
}

export function cellEnv(cell, base) {
  const [theme, size, locale] = cell.split("-");
  return { ...base, theme, text_size: size, locale };
}

const MAJOR_RE = /contrast|hit region|clipped|dynamic type/i;

function auditFinding(a, { screen, env, evidence }) {
  const who = a.label || a.id || a.elementType || "an element without accessibility info";
  return {
    source: "audit", platform: "ios", screen, element: a.id || "-",
    category: "accessibility", severity: MAJOR_RE.test(a.description) ? "major" : "minor",
    title: `${a.description} on ${who}`,
    observed: `The accessibility audit reports "${a.description}" for ${a.elementType ? `the ${a.elementType} ` : ""}"${who}" on ${screen} (${env.theme}, text ${env.text_size}, ${env.locale}).`,
    expected: `The accessibility audit reports no issue on ${screen}.`,
    steps: [
      "Launch Cleon on the demo account (-OnePassDemoData YES -OnePassRX YES)",
      `Open the ${screen} screen with ${env.theme} appearance, text size ${env.text_size}, locale ${env.locale}`,
      "Run the accessibility audit",
    ],
    evidence: [evidence], env,
  };
}

function testFinding({ name, message }, { cell, env, evidence }) {
  const test = name.replace(/\(\)$/, "");
  return {
    source: "audit", platform: "ios", screen: "home", element: "-", category: "bug", severity: "major",
    title: `UI test failed: ${test}`,
    observed: message,
    expected: "The test passes",
    steps: [`Run RXBridgeUITests/${test} on Cleon in cell ${cell}`],
    evidence: [evidence], env,
  };
}

const failureText = (n) => [...walk(n.children)].filter((m) => m.nodeType === "Failure Message").map((m) => String(m.name));

// `tests` is the JSON of `xcresulttool get test-results tests`. `screenshotFor(screen)` returns the
// run-relative capture of that screen or a falsy value; a finding without its own capture is dropped
// and named in `notes` (never linked to another screen's capture). A failed test that is not an
// audit (or an audit with no parseable line) becomes a "UI test failed" bug finding, pinned to the
// home capture, and is always named in `notes`.
export function auditFindings(tests, { env, cell = "", screenshotFor, notes = [] }) {
  const out = [];
  for (const n of walk(tests.testNodes)) {
    if (n.nodeType !== "Test Case" || n.result !== "Failed") continue;
    const screen = screenOf(n.name);
    const messages = failureText(n);
    let issues = 0;
    if (screen) {
      const seen = new Set(); // the audit repeats a line for each element it cannot name
      const evidence = screenshotFor?.(screen);
      for (const msg of messages) {
        for (const line of msg.split("\n")) {
          const a = parseAuditLine(line);
          if (!a || seen.has(line.trim())) continue;
          seen.add(line.trim());
          issues++;
          if (evidence) out.push(auditFinding(a, { screen, env, evidence }));
          else notes.push(`design pass: cell ${cell}: audit finding "${a.description}" on ${screen} dropped, no ${screen} capture`);
        }
      }
    }
    if (screen && issues > 0) continue;
    const message = messages.join(" | ").replace(/\s+/g, " ").trim() || "no failure message";
    notes.push(`design pass: cell ${cell}: test ${n.name} failed: ${message}`);
    const evidence = screenshotFor?.("home");
    if (evidence) out.push(testFinding({ name: n.name, message }, { cell, env, evidence }));
    else notes.push(`design pass: cell ${cell}: no finding for ${n.name}, no home capture`);
  }
  return out;
}

// "iphone-home-light" -> "home"; "iphone-password-dark@3x" -> "item.detail".
function screenOfCapture(name) {
  const m = /^iphone-(.+?)-(?:light|dark)(?:@\dx)?$/i.exec(name);
  const s = m ? m[1] : name;
  return SCREEN_CAPTURE[s] ?? s;
}

export function slugify(s) {
  return s.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
}

export function dbdiffFindings(report, { env, exists, dir = "dbdiff" }) {
  const out = [];
  for (const row of report.rows ?? []) {
    if (row.passed) continue;
    const screen = screenOfCapture(row.name);
    const diff = `${dir}/images/${slugify(row.name)}-diff.png`;
    const shot = `shots/design/${env.theme}-${env.text_size}-${env.locale}/${row.name.replace(/@\dx$/i, "")}.png`;
    const evidence = [exists(diff) ? diff : shot];
    const detail = (row.problems ?? []).join("; ") || "the capture differs from the Penpot board";
    out.push({
      source: "dbdiff", platform: "ios", screen, element: "-", category: "visual",
      severity: row.ssim !== undefined && row.ssim < 0.9 ? "major" : "minor",
      title: `${screen} differs from the Penpot board`,
      observed: `The ${screen} capture does not match its Penpot export: ${detail}.`,
      expected: `The ${screen} capture matches its Penpot export within the parity thresholds.`,
      steps: [
        "Launch Cleon on the demo account in the RX look",
        `Capture the ${screen} screen (${env.theme}, text ${env.text_size}, ${env.locale})`,
        "Compare it with the Penpot export using dbdiff",
      ],
      evidence, env,
    });
  }
  return out;
}

function baseEnv(runDir) {
  let sha = "unknown";
  try { sha = JSON.parse(readFileSync(path.join(runDir, "run.json"), "utf8")).sha ?? sha; } catch {}
  return {
    sha, device: "Cleon (iPhone 17 Pro)", os: process.env.UX_BENCH_OS || "iOS 27.2",
    theme: "light", text_size: "L", locale: "en",
  };
}

function note(runDir, line) {
  console.error(line);
  appendFileSync(path.join(runDir, "report.md"), line + "\n");
}

export function append(runDir, findings, cell) {
  const lines = [];
  for (const f of findings) {
    const errs = validateFinding(f);
    const bad = errs.length ? errs.join("; ") : checkEvidence(f, runDir);
    if (bad) {
      note(runDir, `design pass: cell ${cell}: dropped finding "${f.title}": ${bad}`);
      continue;
    }
    lines.push(JSON.stringify(f));
  }
  if (lines.length) appendFileSync(path.join(runDir, "findings.jsonl"), lines.join("\n") + "\n");
  return lines.length;
}

function main(argv) {
  const dbdiff = argv[0] === "--dbdiff";
  const [input, cell, runDirArg] = dbdiff ? argv.slice(1) : argv;
  if (!input || !cell || !runDirArg) {
    console.error("usage: xcresult-findings.mjs [--dbdiff <report.json>|<bundle>] <cell> <runDir>");
    return 64;
  }
  const runDir = path.resolve(runDirArg);
  const env = cellEnv(cell, baseEnv(runDir));
  let found;
  if (dbdiff) {
    const report = JSON.parse(readFileSync(input, "utf8"));
    found = dbdiffFindings(report, { env, exists: (rel) => existsSync(path.join(runDir, rel)) });
  } else {
    const raw = execFileSync("xcrun", ["xcresulttool", "get", "test-results", "tests", "--path", input, "--compact"],
      { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    const shotsRel = `shots/design/${cell}`;
    const screenshotFor = (screen) => {
      const rel = `${shotsRel}/iphone-${CAPTURE_SCREEN[screen] ?? screen}-${env.theme}.png`;
      return existsSync(path.join(runDir, rel)) ? rel : null;
    };
    const notes = [];
    found = auditFindings(JSON.parse(raw), { env, cell, screenshotFor, notes });
    for (const l of notes) note(runDir, l);
  }
  const n = append(runDir, found, cell);
  console.log(`${n} ${dbdiff ? "dbdiff" : "audit"} finding(s) for ${cell}`);
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  process.exitCode = main(process.argv.slice(2));
}
