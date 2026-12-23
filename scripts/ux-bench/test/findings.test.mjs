import test from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  validateFinding, normalizeTitle, fingerprint, isSecurity,
  checkEvidence, categoryLabels, renderIssue, decide,
} from "../lib/findings.mjs";

const runDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", "run");
const base = {
  source: "explore", platform: "ios", screen: "home", element: "rx.home.search",
  category: "ux", severity: "minor", title: "Search field loses its text after a lock",
  observed: "The field is empty after unlocking.", expected: "The query comes back.",
  steps: ["Open Cleon", "Type bank", "Lock", "Unlock"],
  persona: "P3", intent: "I want to find my bank login again",
  evidence: ["shots/ok.png", "video/ios-P3.mp4#t=41"],
  env: { sha: "abc1234", device: "Cleon (iPhone 17 Pro)", os: "iOS 27.2", theme: "dark", text_size: "L", locale: "en" },
};

test("normalizeTitle strips accents, digits, punctuation, emoji", () => {
  assert.equal(normalizeTitle("  Échec   de copie 42 ✅!! "), "echec de copie");
});

test("fingerprint is stable across accents and case", () => {
  const a = fingerprint({ ...base, title: "Échec de copie" });
  const b = fingerprint({ ...base, title: "echec de COPIE!" });
  assert.equal(a, b); assert.match(a, /^[0-9a-f]{12}$/);
  assert.notEqual(a, fingerprint({ ...base, title: "Échec de copie", screen: "settings" }));
});

test("security guard catches category and French wording", () => {
  assert.ok(isSecurity({ ...base, category: "security" }));
  assert.ok(isSecurity({ ...base, observed: "le mot de passe s'affiche en clair dans la liste" }));
  assert.ok(isSecurity({ ...base, observed: "Password shown in plain text after unlock" }));
  assert.ok(isSecurity({ ...base, title: "Autofill fills atlass-cloud.test (wrong origin)" }));
  assert.ok(!isSecurity({ ...base, title: "Toast missing after copy" }));
});

test("missing evidence file is a reason", () => {
  assert.match(checkEvidence({ ...base, evidence: ["shots/nope.png"] }, runDir), /nope\.png/);
  assert.equal(checkEvidence({ ...base, evidence: ["shots/ok.png", "video/ios.mp4#t=4"] }, runDir), null);
});

test("decide: open match comments only with new evidence, closed match is a regression", () => {
  const fp = fingerprint(base);
  const open = [{ number: 7, state: "OPEN", body: `x <!-- ux-bench:fp=${fp} run=r1 -->` }];
  assert.equal(decide({ ...base, env: { ...base.env, sha: "new" } }, open, new Set()).action, "comment");
  const seen = open.map((i) => ({ ...i, body: `${i.body}\nsha ${base.env.sha} ios P3` }));
  assert.equal(decide(base, seen, new Set()).action, "skip");
  assert.deepEqual(decide({ ...base, env: { ...base.env, sha: "new" } }, open, new Set()), { action: "comment", issue: 7 });
  assert.deepEqual(decide(base, [{ ...open[0], state: "CLOSED" }], new Set()), { action: "create", regressionOf: 7 });
  assert.equal(decide(base, [], new Set([fp])).action, "skip");
  assert.deepEqual(decide(base, [], new Set()), { action: "create" });
});

test("decide without persona checks sha and platform only", () => {
  const f = { ...base, persona: undefined };
  const fp = fingerprint(f);
  const ex = [{ number: 3, state: "OPEN", body: `<!-- ux-bench:fp=${fp} run=r -->\nabc1234 ios` }];
  assert.equal(decide(f, ex, new Set()).action, "skip");
});

test("renderIssue has every section, the marker and pinned image URLs", () => {
  const r = renderIssue(base, { runId: "run1", assetBase: "https://raw.example/sha/2026-12-19" });
  assert.equal(r.title, "[ios] " + base.title);
  assert.deepEqual(r.labels, ["ux-bench", "enhancement"]);
  for (const h of ["## Summary", "## Steps to reproduce", "## Expected", "## Observed", "## Evidence", "## Persona and intent", "## Environment"]) {
    assert.ok(r.body.includes(h), h);
  }
  assert.match(r.body, /1\. Open Cleon\n2\. Type bank/);
  const fp = fingerprint(base);
  assert.ok(r.body.includes(`![ok.png](https://raw.example/sha/2026-12-19/${fp}/shots/ok.png)`));
  assert.ok(r.body.includes("video/ios-P3.mp4#t=41"));
  assert.ok(!r.body.includes("](video"));
  assert.match(r.body, new RegExp(`<!-- ux-bench:fp=${fp} run=run1 -->\\s*$`));
  assert.ok(!r.body.includes("\u2014"));
});

test("renderIssue: regression, source without persona, ext prefix", () => {
  const f = { ...base, source: "grid", platform: "ext", category: "bug", persona: undefined, intent: undefined };
  const r = renderIssue(f, { runId: "r", assetBase: "b", regressionOf: 9 });
  assert.ok(r.body.startsWith("Reopens #9."));
  assert.deepEqual(r.labels, ["ux-bench", "bug", "regression"]);
  assert.ok(!r.body.includes("## Persona and intent"));
  assert.ok(r.title.startsWith("[ext] "));
});

test("categoryLabels", () => {
  assert.deepEqual(categoryLabels("bug"), ["bug"]);
  assert.deepEqual(categoryLabels("accessibility"), ["accessibility"]);
  for (const c of ["ux", "visual", "copy", "i18n"]) assert.deepEqual(categoryLabels(c), ["enhancement"]);
  assert.deepEqual(categoryLabels("security"), []);
});

test("validateFinding accepts a good finding, rejects bad ones", () => {
  assert.deepEqual(validateFinding(base), []);
  assert.ok(validateFinding({ ...base, platform: "tv" }).some((e) => /platform/.test(e)));
  assert.ok(validateFinding({ ...base, steps: [] }).some((e) => /steps/.test(e)));
  assert.ok(validateFinding({ ...base, evidence: [] }).some((e) => /evidence/.test(e)));
  assert.ok(validateFinding({ ...base, env: { sha: "x" } }).some((e) => /env/.test(e)));
  assert.ok(validateFinding({ ...base, title: undefined }).some((e) => /title/.test(e)));
  assert.ok(validateFinding(null).length > 0);
});

test("category changes the fingerprint", () => {
  assert.notEqual(fingerprint(base), fingerprint({ ...base, category: "bug" }));
});

test("evidence must be png, mp4 or mov", () => {
  assert.ok(validateFinding({ ...base, evidence: ["shots/a.gif"] }).some((e) => /evidence/.test(e)));
  assert.deepEqual(validateFinding({ ...base, evidence: ["a.png", "v.MOV#t=3", "v.mp4"] }), []);
});

test("security regex uses word boundaries and unaccented fallbacks", () => {
  assert.ok(!isSecurity({ ...base, title: "original layout", observed: "the secretary view is off" }));
  assert.ok(isSecurity({ ...base, observed: "wrong origin used" }));
  assert.ok(isSecurity({ ...base, observed: "cle privee visible" }));
  assert.ok(isSecurity({ ...base, observed: "erreur de dechiffrement" }));
  assert.ok(isSecurity({ ...base, observed: "a secret is shown" }));
});

test("Secret Key as a screen name is not security, unless it is exposed", () => {
  assert.ok(!isSecurity({ ...base, observed: "I ticked the Secret Key checkbox and Continue ignored my tap" }));
  assert.ok(!isSecurity({ ...base, title: "Store Your Secret Key step has no Skip", observed: "Only a Continue button" }));
  assert.ok(!isSecurity({ ...base, observed: "la case Clé secrète ne répond pas" }));
  assert.ok(isSecurity({ ...base, observed: "The full Secret Key is shown on the home screen" }));
  assert.ok(isSecurity({ ...base, observed: "La clé secrète est affichée en clair" }));
  assert.ok(isSecurity({ ...base, observed: "Secret Key copied without a reveal" }));
  assert.ok(isSecurity({ ...base, observed: "the Secret Key screen also prints a private key" }));
  assert.ok(isSecurity({ ...base, observed: "a secret is shown" }));
});

test("security guard scans expected, steps and intent", () => {
  assert.ok(isSecurity({ ...base, expected: "The password should never appear in clear text" }));
  assert.ok(isSecurity({ ...base, steps: ["Open Cleon", "Observe the private key on screen"] }));
  assert.ok(isSecurity({ ...base, intent: "check the pairing code" }));
});

test("evidence outside the run dir or absolute is rejected", () => {
  assert.match(checkEvidence({ ...base, evidence: ["../x.png"] }, runDir), /outside/);
  assert.match(checkEvidence({ ...base, evidence: ["/etc/x.png"] }, runDir), /outside/);
});
