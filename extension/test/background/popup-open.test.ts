// The popup's first reads (OP-35): the plan never holds the list, the list and the plan leave together.
import { describe, expect, it } from "vitest";
import type { PlanOut } from "../../src/shared/messages";
import { PopupBackend, type PopupDeps } from "../../src/background/popup";

const SITE = "https://atlas-cloud.test";
const item = { item_id: "it_01", title: "Atlas", subtitle: "alex@atlas.dev", kind: "login" };

function backend(plan: PopupDeps["plan"], order: string[] = []) {
  const deps = {
    ext: { tabs: { query: async () => [{ id: 7, url: `${SITE}/login` }] } },
    area: { remove: async () => undefined },
    session: {
      request: async (req: { op: string }) => {
        order.push(req.op);
        await new Promise((r) => setTimeout(r, 5));
        return req.op === "status" ? { locked: false, account: "a", vaults: 1 } : { items: [item] };
      },
      onLocked: () => undefined,
    },
    pairing: { takeJustPaired: () => false },
    filler: {},
    analyses: {},
    plan,
    planWaitMs: 20,
  } as unknown as PopupDeps;
  return new PopupBackend(deps);
}

describe("popup background: the first reads", () => {
  it("a plan later than planWaitMs: the suggestions come without its line", async () => {
    const b = backend(() => new Promise<PlanOut | null>(() => undefined));
    const t0 = Date.now();
    const s = await b.suggestions();
    expect(Date.now() - t0).toBeLessThan(500);
    expect(s).toEqual({ domain: "atlas-cloud.test", items: [item] });
  });

  it("a plan that fails: the suggestions alone", async () => {
    const b = backend(async () => {
      throw new Error("no content script");
    });
    expect(await b.suggestions()).toEqual({ domain: "atlas-cloud.test", items: [item] });
  });

  it("the plan is asked before the list answers, not after it", async () => {
    const order: string[] = [];
    const b = backend(async () => {
      order.push("plan");
      return null;
    }, order);
    await b.suggestions();
    expect(order).toEqual(["plan", "list_for_origin"]);
  });

  it("status asks the session with the stall guard", async () => {
    const seen: unknown[] = [];
    const b = new PopupBackend({
      ext: { tabs: { query: async () => [] } },
      area: { remove: async () => undefined },
      session: {
        request: async (_req: unknown, opts?: unknown) => {
          seen.push(opts);
          return { locked: false, account: "a", vaults: 1 };
        },
        onLocked: () => undefined,
      },
      pairing: { takeJustPaired: () => false },
      filler: {},
      analyses: {},
      statusStallMs: 1234,
    } as unknown as PopupDeps);
    await b.status();
    expect(seen).toEqual([{ stallMs: 1234 }]);
  });
});
