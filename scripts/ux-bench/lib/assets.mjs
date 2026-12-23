// Pushes PNG evidence to the orphan branch ux-bench-assets without touching
// the working tree, the index or HEAD (temporary GIT_INDEX_FILE).
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { resolveEvidence } from "./findings.mjs";

const BRANCH = "ux-bench-assets";
export const RAW_BASE = "https://raw.githubusercontent.com/soma-intelligence/onepass";

export function pushAssets(runDir, files, date, exec = execFileSync) {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "ux-bench-index-"));
  const env = { ...process.env, GIT_INDEX_FILE: path.join(tmp, "index") };
  const here = path.dirname(fileURLToPath(import.meta.url));
  let cwd = process.cwd();
  try {
    cwd = String(exec("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8", cwd: here })).trim() || cwd;
  } catch { /* keep process cwd */ }
  const git = (args, opts = {}) => String(exec("git", args, { encoding: "utf8", cwd, ...opts }) ?? "").trim();
  try {
    let parent = null;
    try {
      git(["fetch", "origin", BRANCH]);
    } catch { /* branch may not exist yet */ }
    try {
      parent = git(["rev-parse", "--verify", `origin/${BRANCH}`]) || null;
    } catch { /* orphan root */ }
    if (parent) git(["read-tree", parent], { env });
    for (const { fp, path: p } of files) {
      const r = resolveEvidence(runDir, p);
      if (!r) throw new Error(`evidence outside run dir: ${p}`);
      const blob = git(["hash-object", "-w", r.abs]);
      git(["update-index", "--add", "--cacheinfo", `100644,${blob},${date}/${fp}/${r.rel}`], { env });
    }
    const tree = git(["write-tree"], { env });
    const args = ["commit-tree", tree, "-S", "-m", `ux-bench assets ${date}`];
    if (parent) args.push("-p", parent);
    const sha = git(args);
    git(["push", "origin", `${sha}:refs/heads/${BRANCH}`]);
    return { sha, base: `${RAW_BASE}/${sha}` };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
