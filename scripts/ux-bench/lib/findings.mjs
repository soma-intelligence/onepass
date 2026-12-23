// Finding library of the Cleon UX bench. Pure Node, no dependency.
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";

const SOURCES = ["explore", "grid", "audit", "dbdiff"];
const PLATFORMS = ["ios", "mac", "ext"];
const CATEGORIES = ["bug", "ux", "visual", "accessibility", "copy", "i18n", "security"];
const SEVERITIES = ["blocker", "major", "minor"];
const ENV_KEYS = ["sha", "device", "os", "theme", "text_size", "locale"];
const PREFIX = { ios: "[ios] ", mac: "[mac] ", ext: "[ext] " };

const isStr = (v) => typeof v === "string" && v.trim() !== "";

export function validateFinding(f) {
  if (!f || typeof f !== "object" || Array.isArray(f)) return ["finding must be an object"];
  const errs = [];
  const oneOf = (key, list) => {
    if (!list.includes(f[key])) errs.push(`${key} must be one of ${list.join(", ")}`);
  };
  oneOf("source", SOURCES);
  oneOf("platform", PLATFORMS);
  oneOf("category", CATEGORIES);
  oneOf("severity", SEVERITIES);
  for (const k of ["screen", "element", "title", "observed", "expected"]) {
    if (!isStr(f[k])) errs.push(`${k} must be a non-empty string`);
  }
  for (const k of ["steps", "evidence"]) {
    if (!Array.isArray(f[k]) || f[k].length === 0 || !f[k].every(isStr)) {
      errs.push(`${k} must be a non-empty list of strings`);
    }
  }
  if (Array.isArray(f.evidence)) {
    for (const e of f.evidence) {
      if (isStr(e) && !isPng(e) && !isVideo(e)) errs.push(`evidence must be .png, .mp4 or .mov: ${e}`);
    }
  }
  for (const k of ["persona", "intent"]) {
    if (f[k] !== undefined && !isStr(f[k])) errs.push(`${k} must be a non-empty string when present`);
  }
  if (!f.env || typeof f.env !== "object") errs.push("env must be an object");
  else for (const k of ENV_KEYS) if (!isStr(f.env[k])) errs.push(`env.${k} must be a non-empty string`);
  return errs;
}

export function normalizeTitle(s) {
  return String(s)
    .normalize("NFD")
    .replace(/\p{M}+/gu, "")
    .toLowerCase()
    .replace(/[^\p{L}\s]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function fingerprint(f) {
  const key = [f.platform, f.screen, f.element, f.category, normalizeTitle(f.title)].join("|");
  return createHash("sha1").update(key).digest("hex").slice(0, 12);
}

// Leading boundary on everything; trailing boundary on whole words only (stems may continue).
const L = "\\p{L}";
const SECURITY_RE = new RegExp(
  `(?<!${L})(?:in (?:plain|clear) ?text|en clair|secrets?|private key|cl\\u00e9 priv\\u00e9e|cle privee|origins?|origines?|wrong (?:site|domain)|mauvais (?:site|domaine)|pairing|appairage)(?!${L})`
  + `|(?<!${L})(?:decrypt|d\\u00e9chiffr|dechiffr|crypto)`,
  "iu",
);

// "Secret Key" is the name of a product screen and checkbox, not a leak by itself.
// A finding that names it is security only when it also says the key is exposed.
const SECRET_KEY_RE = new RegExp(`(?<!${L})(?:secret[ -]keys?|cl(?:\u00e9|e)s? secr(?:\u00e8|e)tes?)(?!${L})`, "giu");
const EXPOSED_RE = new RegExp(
  `(?<!${L})(?:shown|shows?|displayed|displays?|visible|in (?:plain|clear)|en clair|copied|copi\u00e9e?|affich\u00e9e?|`
  + `revea\\p{L}*|r\u00e9v\u00e9l\\p{L}*|expos\\p{L}*|leak\\p{L}*|fuit\\p{L}*)(?!${L})`,
  "iu",
);

export function isSecurity(f) {
  if (f.category === "security") return true;
  let text = [f.title, f.observed, f.expected, Array.isArray(f.steps) ? f.steps.join("\n") : f.steps, f.intent]
    .filter((v) => typeof v === "string")
    .join("\n");
  if (text.search(SECRET_KEY_RE) !== -1) {
    if (EXPOSED_RE.test(text)) return true;
    text = text.replace(SECRET_KEY_RE, " ");
  }
  return SECURITY_RE.test(text);
}

const VIDEO_RE = /\.(mp4|mov)(#t=[\d.]+)?$/i;
const isVideo = (e) => VIDEO_RE.test(e);
export const isPng = (e) => typeof e === "string" && e.toLowerCase().endsWith(".png");

// Single place that maps an evidence entry to a file confined to runDir.
// Returns { abs, rel } (rel is posix, relative to runDir) or null when the
// entry is absolute or escapes runDir.
export function resolveEvidence(runDir, e) {
  if (typeof e !== "string" || path.isAbsolute(e)) return null;
  const root = path.resolve(runDir);
  const abs = path.resolve(root, e);
  const rel = path.relative(root, abs);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return { abs, rel: rel.split(path.sep).join("/") };
}

export function checkEvidence(f, runDir) {
  for (const e of f.evidence ?? []) {
    if (isVideo(e)) continue;
    const r = resolveEvidence(runDir, e);
    if (!r) return `evidence path outside run dir or absolute: ${e}`;
    if (!existsSync(r.abs)) return `evidence file missing: ${e}`;
  }
  return null;
}

// Markdown image lines for the png evidence of a finding, pinned under assetBase.
export function imageLines(f, assetBase) {
  const fp = fingerprint(f);
  return f.evidence.filter(isPng).map((e) => {
    const rel = path.posix.normalize(e.split(path.sep).join("/"));
    return `![${path.basename(rel)}](${assetBase}/${fp}/${rel})`;
  });
}

export function categoryLabels(category) {
  if (category === "bug") return ["bug"];
  if (category === "accessibility") return ["accessibility"];
  if (["ux", "visual", "copy", "i18n"].includes(category)) return ["enhancement"];
  return [];
}

export function renderIssue(f, ctx) {
  const fp = fingerprint(f);
  const labels = ["ux-bench", ...categoryLabels(f.category)];
  if (ctx.regressionOf) labels.push("regression");
  const imgs = imageLines(f, ctx.assetBase);
  let k = 0;
  const evidence = f.evidence.map((e) => (isVideo(e) ? `- ${e}` : imgs[k++]));
  const env = f.env;
  const parts = [];
  if (ctx.regressionOf) parts.push(`Reopens #${ctx.regressionOf}.\n`);
  parts.push(`## Summary\n${f.title}. ${f.observed}\n`);
  parts.push(`## Steps to reproduce\n${f.steps.map((s, i) => `${i + 1}. ${s}`).join("\n")}\n`);
  parts.push(`## Expected\n${f.expected}\n`);
  parts.push(`## Observed\n${f.observed}\n`);
  parts.push(`## Evidence\n${evidence.join("\n")}\n`);
  if (!["grid", "audit", "dbdiff"].includes(f.source) && f.persona) {
    parts.push(`## Persona and intent\n${f.persona}${f.intent ? `: "${f.intent}"` : ""}\n`);
  }
  parts.push(
    `## Environment\nCleon ${env.sha}, ${env.os} on ${env.device}, ${env.theme}, text ${env.text_size}, ${env.locale}, platform ${f.platform}\n`,
  );
  parts.push(`<!-- ux-bench:fp=${fp} run=${ctx.runId} -->\n`);
  return { title: PREFIX[f.platform] + f.title, body: parts.join("\n"), labels };
}

export function decide(f, existing, publishedFps) {
  const fp = fingerprint(f);
  if (publishedFps.has(fp)) return { action: "skip", reason: "already published in this run" };
  const marker = `ux-bench:fp=${fp}`;
  const matches = existing.filter((i) => i.body.includes(marker));
  const open = matches.find((i) => i.state === "OPEN");
  if (open) {
    const seen = open.body.includes(f.env.sha) && open.body.includes(f.platform)
      && (!f.persona || open.body.includes(f.persona));
    return seen
      ? { action: "skip", reason: `#${open.number} already has this evidence` }
      : { action: "comment", issue: open.number };
  }
  if (matches.length) {
    return { action: "create", regressionOf: Math.max(...matches.map((i) => i.number)) };
  }
  return { action: "create" };
}
