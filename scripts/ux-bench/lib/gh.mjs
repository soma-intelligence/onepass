// Thin gh wrapper. All calls go through an injectable exec (execFileSync shape).
import { execFileSync } from "node:child_process";

export const REPO = "soma-intelligence/onepass";

const LABELS = {
  "ux-bench": ["5319E7", "Found by the Cleon UX bench"],
  regression: ["B60205", "Came back after being closed"],
};

export function makeGh(exec = execFileSync) {
  const gh = (args) => String(exec("gh", args, { encoding: "utf8" }) ?? "");
  return {
    authStatus() {
      gh(["auth", "status"]);
    },
    listIssues() {
      const out = gh([
        "issue", "list", "--repo", REPO, "--label", "ux-bench", "--state", "all",
        "--limit", "1000", "--json", "number,state,body,comments",
      ]);
      return JSON.parse(out || "[]").map((i) => ({
        number: i.number,
        state: i.state,
        body: [i.body ?? "", ...(i.comments ?? []).map((c) => c.body ?? "")].join("\n"),
      }));
    },
    ensureLabels(names) {
      for (const n of names) {
        const [color, desc] = LABELS[n] ?? ["EDEDED", ""];
        gh(["label", "create", n, "--repo", REPO, "--color", color, "--description", desc, "--force"]);
      }
    },
    create({ title, body, labels }) {
      const args = ["issue", "create", "--repo", REPO, "--title", title, "--body", body];
      for (const l of labels) args.push("--label", l);
      const url = gh(args).trim().split("\n").pop();
      const m = /(\d+)$/.exec(url);
      if (!m) throw new Error(`cannot parse issue url: ${url}`);
      return { number: Number(m[1]), url };
    },
    comment(number, body) {
      gh(["issue", "comment", String(number), "--repo", REPO, "--body", body]);
    },
  };
}
