// The popup opens at once and always shows something (OP-35): its last shape, resilient reads.
import { describe, expect, it } from "vitest";
import type { UiToBg } from "../../src/shared/messages";
import {
  POPUP_CACHE_KEY,
  READ_RETRY_MS,
  SKELETON_MAX_ROWS,
  parsePopupCache,
  popupCacheStore,
  resilientSend,
} from "../../src/ui/popup-boot";
import { mountPopup } from "../../src/ui/popup";
import { FakeWorker, ManualTimers, type Reply, login, root, text } from "./helpers";

function memoryStorage(seed: Record<string, string> = {}) {
  const m = new Map(Object.entries(seed));
  return {
    m,
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => void m.set(k, v),
    removeItem: (k: string) => void m.delete(k),
  };
}

const STATUS = { locked: false, account: "alex@atlas.dev", vaults: 2 };

describe("popup shape cache", () => {
  it("reads only a strict shape", () => {
    expect(parsePopupCache('{"shell":"main","rows":3}')).toEqual({ shell: "main", rows: 3 });
    expect(parsePopupCache('{"shell":"locked","rows":0}')).toEqual({ shell: "locked", rows: 0 });
    for (const bad of [null, "", "x", "[]", '{"shell":"other","rows":1}', '{"shell":"main","rows":-1}', `{"shell":"main","rows":${SKELETON_MAX_ROWS + 1}}`, '{"shell":"main","rows":1.5}', "a".repeat(65)]) {
      expect(parsePopupCache(bad)).toBeNull();
    }
  });

  it("writes the shell and a capped row count, nothing else", () => {
    const st = memoryStorage();
    const c = popupCacheStore(st);
    c.write({ shell: "main", rows: 40 });
    expect(st.m.get(POPUP_CACHE_KEY)).toBe(`{"shell":"main","rows":${SKELETON_MAX_ROWS}}`);
    expect(c.read()).toEqual({ shell: "main", rows: SKELETON_MAX_ROWS });
    c.write(null);
    expect(st.m.has(POPUP_CACHE_KEY)).toBe(false);
  });

  it("a storage that throws, or none: no shape, no throw", () => {
    const broken = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("full");
      },
      removeItem: () => undefined,
    };
    expect(popupCacheStore(broken).read()).toBeNull();
    expect(() => popupCacheStore(broken).write({ shell: "main", rows: 1 })).not.toThrow();
    expect(popupCacheStore(null).read()).toBeNull();
  });
});

describe("resilientSend", () => {
  const flush = async () => {
    for (let i = 0; i < 5; i++) await Promise.resolve();
  };

  it("a read the worker did not receive goes again, then answers", async () => {
    const timers = new ManualTimers();
    let n = 0;
    const send = resilientSend(async () => {
      n++;
      if (n === 1) throw new Error("Could not establish connection. Receiving end does not exist.");
      if (n === 2) return undefined;
      return { ok: STATUS };
    }, timers);
    const p = send({ type: "popup_status" });
    for (let i = 0; i < 3; i++) {
      await flush();
      // Only the retry waits run, never the deadline.
      const retries = [...timers.timeouts.entries()].slice(1);
      for (const [id, fn] of retries) {
        timers.timeouts.delete(id);
        fn();
      }
    }
    expect(await p).toEqual({ ok: STATUS });
    expect(n).toBe(3);
  });

  it("gives up after its retries with nothing (the popup's internal error)", async () => {
    const timers = new ManualTimers();
    let n = 0;
    const send = resilientSend(async () => {
      n++;
      throw new Error("gone");
    }, timers);
    const p = send({ type: "popup_suggestions" });
    for (let i = 0; i <= READ_RETRY_MS.length; i++) {
      await flush();
      for (const [id, fn] of [...timers.timeouts.entries()].slice(1)) {
        timers.timeouts.delete(id);
        fn();
      }
    }
    expect(await p).toBeUndefined();
    expect(n).toBe(READ_RETRY_MS.length + 1);
  });

  it("a read with no answer ends with timeout", async () => {
    const timers = new ManualTimers();
    const send = resilientSend(() => new Promise(() => undefined), timers);
    const p = send({ type: "popup_status" });
    timers.runTimeouts();
    expect(await p).toEqual({ err: "timeout" });
  });

  it("a gesture goes once, never again, no deadline", async () => {
    const timers = new ManualTimers();
    let n = 0;
    const send = resilientSend(async () => {
      n++;
      throw new Error("gone");
    }, timers);
    await expect(send({ type: "popup_fill", itemId: "it_01" } as UiToBg)).rejects.toThrow("gone");
    expect(n).toBe(1);
    expect(timers.timeouts.size).toBe(0);
  });
});

describe("popup shell", () => {
  const items = [login("it_01"), login("it_02")];
  function worker(over: (m: UiToBg) => Reply | null = () => null) {
    return new FakeWorker((m) => {
      const x = over(m);
      if (x) return x;
      switch (m.type) {
        case "popup_status":
          return { ok: STATUS };
        case "popup_suggestions":
          return { ok: { domain: "atlas-cloud.test", items } };
        case "popup_search":
          return { ok: { items: [login("it_09", { title: "GitHub (Atlas)" })] } };
        default:
          return { ok: {} };
      }
    });
  }

  it("the last list's shape is drawn before any answer: full size, skeleton rows, a live search field", async () => {
    const st = memoryStorage({ [POPUP_CACHE_KEY]: '{"shell":"main","rows":3}' });
    const r = root();
    r.ownerDocument.body.classList.add("compact");
    let release!: () => void;
    const gate = new Promise<void>((res) => (release = res));
    const w = worker();
    const handle = mountPopup(r, {
      send: async (m) => {
        await gate;
        return w.send(m);
      },
      timers: new ManualTimers(),
      cache: popupCacheStore(st),
    });
    // Before the worker answers.
    expect(r.ownerDocument.body.classList.contains("compact")).toBe(false);
    expect(r.querySelectorAll(".sk-row")).toHaveLength(3);
    const early = r.querySelector<HTMLInputElement>("input[data-early]")!;
    expect(r.ownerDocument.activeElement).toBe(early);
    early.value = "git";
    release();
    await handle.ready;
    await handle.settled();
    expect(r.querySelectorAll(".sk-row")).toHaveLength(0);
    // What was typed is kept and searched.
    const input = r.querySelector<HTMLInputElement>("input[type=search]")!;
    expect(input.value).toBe("git");
    expect(w.sent.find((m) => m.type === "popup_search")).toEqual({ type: "popup_search", query: "git" });
    expect(text(r)).toContain("GitHub (Atlas)");
    expect(st.m.get(POPUP_CACHE_KEY)).toBe('{"shell":"main","rows":2}');
  });

  it("no shape yet: the neutral mark, then the list is remembered", async () => {
    const st = memoryStorage();
    const r = root();
    const handle = mountPopup(r, { send: worker().send, timers: new ManualTimers(), cache: popupCacheStore(st) });
    expect(r.querySelectorAll(".sk-row")).toHaveLength(0);
    await handle.ready;
    expect(st.m.get(POPUP_CACHE_KEY)).toBe('{"shell":"main","rows":2}');
  });

  it("a locked last popup asks the native vault with the status, once", async () => {
    const st = memoryStorage({ [POPUP_CACHE_KEY]: '{"shell":"locked","rows":0}' });
    const w = worker((m) => (m.type === "popup_status" ? { ok: { ...STATUS, locked: true } } : m.type === "popup_vault" ? { err: "invalid" } : null));
    const handle = mountPopup(root(), { send: w.send, timers: new ManualTimers(), cache: popupCacheStore(st) });
    await handle.ready;
    await handle.settled();
    expect(w.types().slice(0, 2)).toEqual(["popup_vault", "popup_status"]);
    expect(w.types().filter((t) => t === "popup_vault")).toHaveLength(1);
    expect(st.m.get(POPUP_CACHE_KEY)).toBe('{"shell":"locked","rows":0}');
  });

  it("unpaired or a missing app forgets the shape", async () => {
    for (const err of ["unpaired", "host_missing"]) {
      const st = memoryStorage({ [POPUP_CACHE_KEY]: '{"shell":"main","rows":2}' });
      const w = worker((m) => (m.type === "popup_status" ? { err } : null));
      const handle = mountPopup(root(), { send: w.send, timers: new ManualTimers(), cache: popupCacheStore(st) });
      await handle.ready;
      expect(st.m.has(POPUP_CACHE_KEY)).toBe(false);
    }
  });
});
