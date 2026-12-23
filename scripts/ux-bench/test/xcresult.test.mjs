import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { validateFinding } from "../lib/findings.mjs";
import { auditFindings, screenOf, parseAuditLine, dbdiffFindings, append } from "../xcresult-findings.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const tests = JSON.parse(readFileSync(path.join(here, "fixtures", "xcresult-tests.json"), "utf8"));
const env = { sha: "abc1234", device: "Cleon (iPhone 17 Pro)", os: "iOS 27.2", theme: "light", text_size: "L", locale: "en" };

test("screenOf maps test names", () => {
  assert.equal(screenOf("testHomeAccessibilityAudit()"), "home");
  assert.equal(screenOf("testItemAccessibilityAudit()"), "item.detail");
  assert.equal(screenOf("testWatchtowerAccessibilityAudit()"), "watchtower");
});

test("parseAuditLine splits description, id and label", () => {
  assert.deepEqual(parseAuditLine('Contrast failed [StaticText id="rx.home.hero.caption" label="Ready to fill"]'),
    { description: "Contrast failed", elementType: "StaticText", id: "rx.home.hero.caption", label: "Ready to fill" });
  assert.deepEqual(parseAuditLine("Contrast failed [no element]"),
    { description: "Contrast failed", elementType: "", id: "", label: "" });
  assert.equal(parseAuditLine("failed - Accessibility audit found 2 issue(s):"), null);
});

test("audit failures become valid findings; other failures and passes yield none", () => {
  const notes = [];
  const found = auditFindings(tests, { cell: "light-L-en", env, notes, screenshotFor: (s) => `shots/design/light-L-en/iphone-${s}-light.png` });
  // The real failing run: 3 identical "Contrast failed [no element]" lines and one other issue.
  assert.equal(found.length, 3);
  for (const f of found) assert.deepEqual(validateFinding(f), []);
  const audits = found.filter((f) => f.category === "accessibility");
  assert.deepEqual(audits.map((f) => f.screen), ["home", "home"]);
  assert.deepEqual(audits.map((f) => f.element), ["-", "-"]);
  assert.deepEqual(audits.map((f) => f.title), ["Contrast failed on an element without accessibility info", "Potentially inaccessible text on an element without accessibility info"]);
  assert.ok(found.every((f) => f.source === "audit" && f.platform === "ios"));
});

test("a failed non-audit test becomes a bug finding on the home capture and a report line", () => {
  const notes = [];
  const found = auditFindings(tests, { cell: "light-L-en", env, notes, screenshotFor: (s) => `shots/design/light-L-en/iphone-${s}-light.png` });
  const bug = found.find((f) => f.category === "bug");
  assert.equal(bug.severity, "major");
  assert.equal(bug.title, "UI test failed: testCopyShowsToast");
  assert.equal(bug.expected, "The test passes");
  assert.deepEqual(bug.steps, ["Run RXBridgeUITests/testCopyShowsToast on Cleon in cell light-L-en"]);
  assert.deepEqual(bug.evidence, ["shots/design/light-L-en/iphone-home-light.png"]);
  assert.match(bug.observed, /XCTAssertTrue failed/);
  assert.ok(notes.some((l) => /cell light-L-en: test testCopyShowsToast\(\) failed: XCTAssertTrue failed/.test(l)));
});

test("a missing capture drops the finding with a note, never another capture", () => {
  const notes = [];
  const have = new Set(["shots/design/light-L-en/iphone-home-light.png"]);
  const found = auditFindings(tests, { cell: "light-L-en", env, notes, screenshotFor: (s) => {
    const rel = `shots/design/light-L-en/iphone-${s === "home" ? "home" : s}-light.png`;
    return have.has(rel) && s !== "home" ? rel : null;
  } });
  assert.equal(found.length, 0);
  assert.ok(notes.some((l) => /dropped, no home capture/.test(l)));
  assert.ok(notes.some((l) => /no finding for testCopyShowsToast\(\), no home capture/.test(l)));
});

test("append drops a finding whose evidence file does not exist and notes it in report.md", () => {
  const run = mkdtempSync(path.join(os.tmpdir(), "uxb-"));
  mkdirSync(path.join(run, "shots"), { recursive: true });
  writeFileSync(path.join(run, "shots", "ok.png"), "x");
  const mk = (title, ev) => ({
    source: "audit", platform: "ios", screen: "home", element: "-", category: "accessibility", severity: "minor",
    title, observed: "o", expected: "e", steps: ["s"], evidence: [ev], env,
  });
  const n = append(run, [mk("Has capture", "shots/ok.png"), mk("No capture", "shots/missing.png")], "light-L-en");
  assert.equal(n, 1);
  assert.equal(readFileSync(path.join(run, "findings.jsonl"), "utf8").trim().split("\n").length, 1);
  assert.match(readFileSync(path.join(run, "report.md"), "utf8"), /dropped finding "No capture": evidence file missing/);
});

test("dbdiff failing rows become visual findings, passing rows none", () => {
  const report = { passed: 1, failed: 2, rows: [
    { name: "iphone-home-light", passed: false, ssim: 0.91, ssimThreshold: 0.97, problems: ["SSIM 0.91 below 0.97"] },
    { name: "iphone-settings-light", passed: true, ssim: 0.99, problems: [] },
    { name: "iphone-watchtower-light", passed: false, problems: ["no screenshot"] },
  ] };
  const found = dbdiffFindings(report, { cell: "light-L-en", env, exists: () => true });
  assert.equal(found.length, 2);
  for (const f of found) assert.deepEqual(validateFinding(f), []);
  assert.equal(found[0].screen, "home");
  assert.equal(found[0].source, "dbdiff");
  assert.equal(found[0].category, "visual");
});
