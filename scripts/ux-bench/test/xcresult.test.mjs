import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { validateFinding } from "../lib/findings.mjs";
import { auditFindings, screenOf, parseAuditLine, dbdiffFindings } from "../xcresult-findings.mjs";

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
  const found = auditFindings(tests, { cell: "light-L-en", env, screenshot: "shots/design/light-L-en/iphone-home-light.png" });
  // The real failing run: 3 identical "Contrast failed [no element]" lines and one other issue.
  assert.equal(found.length, 2);
  for (const f of found) assert.deepEqual(validateFinding(f), []);
  assert.deepEqual(found.map((f) => f.screen), ["home", "home"]);
  assert.deepEqual(found.map((f) => f.element), ["-", "-"]);
  assert.deepEqual(found.map((f) => f.title), ["Contrast failed on an element without accessibility info", "Potentially inaccessible text on an element without accessibility info"]);
  assert.ok(found.every((f) => f.source === "audit" && f.category === "accessibility" && f.platform === "ios"));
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
