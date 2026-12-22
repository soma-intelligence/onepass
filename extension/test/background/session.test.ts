import { describe, expect, it } from "vitest";
import { BridgeError } from "../../src/bridge/bytes";
import { BridgeAppError } from "../../src/bridge/client";
import { PairingFlow } from "../../src/background/pairing";
import { BgError, CAP_ACCOUNT_HINTS, MISSING_QUIET_MS, PASSIVE_DELAYS_MS, RECONNECT_DELAYS_MS, Session, toBgError } from "../../src/background/session";
import { MemoryPairingStore, Store } from "../../src/background/store";
import { type Answer, FakeClient, record } from "./fake-client";
import { FakeExt } from "./fake-ext";

async function paired(): Promise<{ ext: FakeExt; store: Store }> {
  const ext = new FakeExt();
  const store = new Store(ext, new MemoryPairingStore());
  await store.setPairing(record());
  return { ext, store };
}

async function rejection(p: Promise<unknown>): Promise<BgError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BgError);
    return e as BgError;
  }
  throw new Error("expected a rejection");
}

describe("Session", () => {
  it("unpaired without a stored record, no connection attempt", async () => {
    const ext = new FakeExt();
    let made = 0;
    const s = new Session({
      store: new Store(ext, new MemoryPairingStore()),
      newClient: () => {
        made++;
        return new FakeClient();
      },
    });
    expect((await rejection(s.getClient())).code).toBe("unpaired");
    expect(made).toBe(0);
  });

  it("opens with the stored pairing and reuses the open client", async () => {
    const { store } = await paired();
    const clients: FakeClient[] = [];
    const s = new Session({
      store,
      newClient: () => {
        const c = new FakeClient();
        clients.push(c);
        return c;
      },
    });
    const a = await s.getClient();
    const b = await s.getClient();
    expect(a).toBe(b);
    expect(clients).toHaveLength(1);
    expect(clients[0]?.openedWith?.pairingId).toEqual(record().pairingId);
  });

  it("concurrent callers share one open (no busy handshake)", async () => {
    const { store } = await paired();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const clients: FakeClient[] = [];
    const s = new Session({
      store,
      newClient: () => {
        const c = new FakeClient(() => ({}), () => gate);
        clients.push(c);
        return c;
      },
    });
    const all = Promise.all([s.getClient(), s.getClient(), s.getClient()]);
    await Promise.resolve();
    release();
    const [a, b, c] = await all;
    expect(a).toBe(b);
    expect(b).toBe(c);
    expect(clients).toHaveLength(1);
    expect(clients[0]?.openCalls).toBe(1);
  });

  it("session_reopens_after_port_close", async () => {
    const { store } = await paired();
    const clients: FakeClient[] = [];
    const s = new Session({
      store,
      newClient: () => {
        const c = new FakeClient((r) => (r.op === "status" ? { locked: false, account: "alex@atlas.dev", vaults: 1 } : {}));
        clients.push(c);
        return c;
      },
    });
    expect(await s.request({ op: "status" })).toEqual({ locked: false, account: "alex@atlas.dev", vaults: 1 });
    clients[0]?.drop();
    expect(await s.request({ op: "status" })).toEqual({ locked: false, account: "alex@atlas.dev", vaults: 1 });
    expect(clients).toHaveLength(2);
    expect(clients[1]?.isOpen).toBe(true);
  });

  it("host_missing_after_initial_attempt_and_3_retries_when_a_gesture_launched_the_app", async () => {
    const { store } = await paired();
    const slept: number[] = [];
    let made = 0;
    const s = new Session({
      store,
      newClient: () => {
        made++;
        return new FakeClient(undefined, async () => {
          throw new BridgeError("transport", "Specified native messaging host not found.");
        });
      },
      sleep: async (ms) => {
        slept.push(ms);
      },
    });
    expect((await rejection(s.withWake(() => true, () => s.getClient()))).code).toBe("host_missing");
    expect(RECONNECT_DELAYS_MS).toEqual([1000, 2000, 4000]);
    expect(slept).toEqual([1000, 2000, 4000]);
    // The first try plus three retries.
    expect(made).toBe(4);
  });

  it("host_missing_after_one_short_retry_when_no_gesture_waits", async () => {
    const { store } = await paired();
    const slept: number[] = [];
    let made = 0;
    const s = new Session({
      store,
      newClient: () => {
        made++;
        return new FakeClient(undefined, async () => {
          throw new BridgeError("transport", "Specified native messaging host not found.");
        });
      },
      sleep: async (ms) => {
        slept.push(ms);
      },
    });
    // A menu opening: nothing launched the app, the honest message comes within a second.
    expect((await rejection(s.getClient())).code).toBe("host_missing");
    expect(PASSIVE_DELAYS_MS).toEqual([1000]);
    expect(slept).toEqual([1000]);
    expect(made).toBe(2);
  });

  it("after the host was found missing, the next openings try once for a while, then retry in full again", async () => {
    const { store } = await paired();
    const slept: number[] = [];
    const clock = { t: 1_000_000 };
    let made = 0;
    let up = false;
    const s = new Session({
      store,
      newClient: () => {
        made++;
        return new FakeClient(undefined, async () => {
          if (!up) throw new BridgeError("transport", "Specified native messaging host not found.");
        });
      },
      sleep: async (ms) => {
        slept.push(ms);
      },
      now: () => clock.t,
    });
    expect((await rejection(s.getClient())).code).toBe("host_missing");
    expect(made).toBe(2);
    // A page that waits asks every second: one try each, no retries.
    clock.t += 1000;
    expect((await rejection(s.getClient())).code).toBe("host_missing");
    expect(made).toBe(3);
    expect(slept).toEqual([1000]);
    // Each miss keeps it quick; past the quiet window the retry is back.
    clock.t += MISSING_QUIET_MS + 1;
    expect((await rejection(s.getClient())).code).toBe("host_missing");
    expect(made).toBe(5);
    // The app is there: the quick try connects, and the next miss is patient again.
    clock.t += 1000;
    up = true;
    const c = (await s.getClient()) as FakeClient;
    expect(made).toBe(6);
    up = false;
    c.drop();
    slept.length = 0;
    expect((await rejection(s.getClient())).code).toBe("host_missing");
    expect(slept).toEqual([1000]);
  });

  it("a missing host is woken once per opening, only for the requests of a trusted gesture", async () => {
    const { store } = await paired();
    const clock = { t: 1_000_000 };
    let made = 0;
    let up = false;
    let launched = false;
    const s = new Session({
      store,
      newClient: () => {
        const n = ++made;
        return new FakeClient(undefined, async () => {
          // Once launched, the app answers from the third try on.
          if (!up && !(launched && n >= 3)) throw new BridgeError("transport", "Specified native messaging host not found.");
          up = true;
        });
      },
      sleep: async () => undefined,
      now: () => clock.t,
    });
    let woken = 0;
    const wake = async () => {
      woken++;
      launched = true;
      return true;
    };
    // No gesture: nothing launches the app.
    expect((await rejection(s.getClient())).code).toBe("host_missing");
    expect(woken).toBe(0);
    clock.t += MISSING_QUIET_MS + 1;
    made = 0;
    // A gesture: woken at the first failed try, once, and the retries find the app.
    await s.withWake(wake, () => s.getClient());
    expect(woken).toBe(1);
    expect(made).toBe(3);
    // Connected: nothing to wake.
    await s.withWake(wake, () => s.getClient());
    expect(woken).toBe(1);
    // The wake does not outlive the gesture's requests.
    ((await s.getClient()) as FakeClient).drop();
    up = false;
    launched = false;
    expect((await rejection(s.getClient())).code).toBe("host_missing");
    expect(woken).toBe(1);
  });

  it("a throwing connectNative counts as a failed attempt", async () => {
    const { store } = await paired();
    let made = 0;
    const s = new Session({
      store,
      newClient: () => {
        made++;
        if (made < 2) throw new Error("no host");
        return new FakeClient();
      },
      sleep: async () => undefined,
    });
    await s.getClient();
    expect(made).toBe(2);
  });

  it("an unknown pairing is unpaired, without retry", async () => {
    const { store } = await paired();
    let made = 0;
    const s = new Session({
      store,
      newClient: () => {
        made++;
        return new FakeClient(undefined, async () => {
          throw new BridgeError("host", "unknown_pairing", "unknown_pairing");
        });
      },
      sleep: async () => undefined,
    });
    expect((await rejection(s.getClient())).code).toBe("unpaired");
    expect(made).toBe(1);
  });

  it("a pairing the app no longer knows: the stale record goes and the app is asked once to vouch again", async () => {
    const { store } = await paired();
    let asked = 0;
    const s = new Session({
      store,
      newClient: () =>
        new FakeClient(undefined, async () => {
          throw new BridgeError("host", "unknown_pairing", "unknown_pairing");
        }),
      sleep: async () => undefined,
      autoPair: async () => {
        asked++;
        return false;
      },
    });
    // Refused (a revoked browser): unpaired, and nothing stale left behind.
    expect((await rejection(s.getClient())).code).toBe("unpaired");
    expect(asked).toBe(1);
    expect(await store.getPairing()).toBeNull();
  });

  it("a bad host MAC is not retried", async () => {
    const { store } = await paired();
    let made = 0;
    const s = new Session({
      store,
      newClient: () => {
        made++;
        return new FakeClient(undefined, async () => {
          throw new BridgeError("bad_mac");
        });
      },
      sleep: async () => undefined,
    });
    expect((await rejection(s.getClient())).code).toBe("bad_mac");
    expect(made).toBe(1);
  });

  it("locked_translated", async () => {
    const { store } = await paired();
    let lockedSeen = 0;
    const s = new Session({
      store,
      newClient: () => new FakeClient(() => new BridgeAppError("locked", "vault is locked")),
    });
    s.onLocked(() => lockedSeen++);
    const e = await rejection(s.request({ op: "list_for_origin", ctx: "menu", origin: "https://atlas-cloud.test" }));
    expect(e.code).toBe("locked");
    // The host's raw message is never surfaced.
    expect(e.message).not.toContain("vault is locked");
    expect(lockedSeen).toBe(1);
  });

  it("an error reply with id null fails the pending request with its code", async () => {
    const { store } = await paired();
    const s = new Session({ store, newClient: () => new FakeClient(() => new BridgeAppError("invalid", "")) });
    expect((await rejection(s.request({ op: "status" }))).code).toBe("invalid");
  });

  it("a request issued while pairing completes succeeds on the adopted client", async () => {
    const { store } = await paired();
    const made: FakeClient[] = [];
    const status = (r: Record<string, unknown>) =>
      r.op === "status" ? { locked: false, account: "alex@atlas.dev", vaults: 1 } : {};
    const newClient = () => {
      // The first port (old pairing) hangs forever; the second pairs.
      const c =
        made.length === 0
          ? new FakeClient(status, () => new Promise<void>(() => undefined))
          : new FakeClient(status, undefined, async (cb) => {
              await cb("123 456");
              return { ...record(), createdAt: 2 };
            });
      made.push(c);
      return c;
    };
    const s = new Session({ store, newClient });
    const flow = new PairingFlow({ store, session: s, newClient });
    const pending = s.request({ op: "status" });
    while (made.length === 0) await new Promise((r) => setTimeout(r, 0));
    await flow.startPairing();
    await flow.confirmPairing();
    expect(await pending).toEqual({ locked: false, account: "alex@atlas.dev", vaults: 1 });
    expect(made[1]?.requests).toEqual([{ op: "status" }]);
    expect(made).toHaveLength(2);
  });

  it("close and forget during an open: waiters see unpaired, the stale client is closed", async () => {
    const { store } = await paired();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const made: FakeClient[] = [];
    const s = new Session({
      store,
      newClient: () => {
        const c = new FakeClient(undefined, () => gate);
        made.push(c);
        return c;
      },
    });
    const p = s.getClient();
    while (made.length === 0) await new Promise((r) => setTimeout(r, 0));
    await store.clearPairing();
    s.close();
    release();
    expect((await rejection(p)).code).toBe("unpaired");
    expect(made[0]?.closed).toBe(true);
  });
});

describe("toBgError", () => {
  it("maps protocol and host failures to stable codes", () => {
    expect(toBgError(new BridgeError("transport")).code).toBe("host_missing");
    expect(toBgError(new BridgeError("timeout")).code).toBe("timeout");
    expect(toBgError(new BridgeError("host", "x", "version")).code).toBe("version");
    expect(toBgError(new BridgeError("host", "x", "weird")).code).toBe("internal");
    expect(toBgError(new BridgeAppError("not_allowed", "")).code).toBe("not_allowed");
    expect(toBgError(new BridgeAppError("made_up", "")).code).toBe("internal");
    // passkey_create: a stored credential of the exclude list (the page gets InvalidStateError).
    expect(toBgError(new BridgeAppError("excluded", "a credential of the exclude list is stored")).code).toBe("excluded");
    expect(toBgError(new BridgeError("host", "x", "excluded")).code).toBe("excluded");
    expect(toBgError(new Error("boom")).code).toBe("internal");
  });

  it("a version mismatch names the side to update when the frame says which is behind", () => {
    expect(toBgError(new BridgeError("version", undefined, undefined, "newer")).code).toBe("version_update_extension");
    expect(toBgError(new BridgeError("version", undefined, undefined, "older")).code).toBe("version_update_app");
    expect(toBgError(new BridgeError("version")).code).toBe("version");
  });
});

describe("Session: a session that died under a request", () => {
  /** Clients in order; the first one's transport dies at its first request. */
  function dyingFirst(store: Store) {
    const clients: FakeClient[] = [];
    const s = new Session({
      store,
      sleep: async () => undefined,
      newClient: () => {
        const first = clients.length === 0;
        const c: FakeClient = new FakeClient((req) => {
          if (first) {
            c.drop();
            return new BridgeError("transport");
          }
          return req.op === "status" ? { locked: false, account: "A", vaults: 1 } : { items: [] };
        });
        clients.push(c);
        return c;
      },
    });
    return { s, clients };
  }

  it("a read is sent once more on a fresh session", async () => {
    const { store } = await paired();
    const { s, clients } = dyingFirst(store);
    await s.getClient();
    expect(await s.request({ op: "status" })).toEqual({ locked: false, account: "A", vaults: 1 });
    expect(clients).toHaveLength(2);
    expect(clients[1]?.requests.map((r) => r.op)).toEqual(["status"]);
  });

  it("a fill is never replayed: the caller sees host_missing, the next request opens a fresh session", async () => {
    const { store } = await paired();
    const { s, clients } = dyingFirst(store);
    await s.getClient();
    expect((await rejection(s.request({ op: "fill_login", ctx: "menu", item_id: "x", vault_id: "v", origin: "https://a.test", fields: ["password"] } as never))).code).toBe("host_missing");
    expect(clients).toHaveLength(1);
    await s.request({ op: "status" });
    expect(clients).toHaveLength(2);
  });

  it("an app error on an open session is not a dead session: no replay", async () => {
    const { store } = await paired();
    const clients: FakeClient[] = [];
    const s = new Session({
      store,
      newClient: () => {
        const c = new FakeClient(() => new BridgeAppError("locked", "vault locked"));
        clients.push(c);
        return c;
      },
    });
    expect((await rejection(s.request({ op: "list_for_origin", ctx: "menu", origin: "https://a.test" }))).code).toBe("locked");
    expect(clients).toHaveLength(1);
    expect(clients[0]?.requests).toHaveLength(1);
  });
});

describe("Session: a session that stalls under a read (stallMs)", () => {
  /** Clients in order; the first one takes every request and never answers. */
  function silentFirst(store: Store) {
    const clients: FakeClient[] = [];
    const s = new Session({
      store,
      sleep: async () => undefined,
      newClient: () => {
        const first = clients.length === 0;
        const c = new FakeClient((req) => {
          if (first) return new Promise(() => undefined);
          return req.op === "status" ? { locked: false, account: "A", vaults: 1 } : { items: [] };
        });
        clients.push(c);
        return c;
      },
    });
    return { s, clients };
  }

  it("the silent session is dropped and the read answered by a fresh one", async () => {
    const { store } = await paired();
    const { s, clients } = silentFirst(store);
    await s.getClient();
    expect(await s.request({ op: "status" }, { stallMs: 5 })).toEqual({ locked: false, account: "A", vaults: 1 });
    expect(clients).toHaveLength(2);
    expect(clients[0]?.closed).toBe(true);
    expect(clients[1]?.requests.map((r) => r.op)).toEqual(["status"]);
    // The fresh session is the session now.
    expect(await s.getClient()).toBe(clients[1]);
  });

  it("an answer within stallMs keeps the session", async () => {
    const { store } = await paired();
    const clients: FakeClient[] = [];
    const s = new Session({
      store,
      newClient: () => {
        const c = new FakeClient(() => ({ locked: false, account: "A", vaults: 1 }));
        clients.push(c);
        return c;
      },
    });
    await s.request({ op: "status" }, { stallMs: 1000 });
    await s.request({ op: "status" }, { stallMs: 1000 });
    expect(clients).toHaveLength(1);
    expect(clients[0]?.closed).toBe(false);
  });

  it("a request that is not a read ignores stallMs: never replayed", async () => {
    const { store } = await paired();
    const { s, clients } = silentFirst(store);
    await s.getClient();
    let settled = false;
    void s
      .request({ op: "fill_login", ctx: "menu", item_id: "x", vault_id: "v", origin: "https://a.test", fields: ["password"] } as never, { stallMs: 5 })
      .finally(() => (settled = true));
    await new Promise((r) => setTimeout(r, 30));
    expect(settled).toBe(false);
    expect(clients).toHaveLength(1);
    expect(clients[0]?.closed).toBe(false);
  });
});

describe("supports: what the app states in `status`", () => {
  it("a session that dies under the question is asked again on a fresh one, once", async () => {
    const made: FakeClient[] = [];
    const dies: Answer = () => {
      made.at(-1)?.drop();
      return new BridgeError("closed");
    };
    const { s, clients } = await session([dies, status([CAP_ACCOUNT_HINTS])], made);
    expect(await Promise.all([s.supports(CAP_ACCOUNT_HINTS), s.supports(CAP_ACCOUNT_HINTS)])).toEqual([true, true]);
    expect(clients.map(asked)).toEqual([1, 1]);
    const dead = await session([dies], made);
    expect(await dead.s.supports(CAP_ACCOUNT_HINTS)).toBe(false);
    expect(dead.clients).toHaveLength(2);
  });

  async function session(answers: Answer[], clients: FakeClient[] = []) {
    const { store } = await paired();
    clients.length = 0;
    const s = new Session({
      store,
      newClient: () => {
        const c = new FakeClient(answers[Math.min(clients.length, answers.length - 1)]);
        clients.push(c);
        return c;
      },
      sleep: async () => undefined,
    });
    return { s, clients };
  }
  const status = (capabilities?: unknown): Answer => () => ({ locked: false, account: "A", vaults: 1, ...(capabilities !== undefined ? { capabilities } : {}) });
  const asked = (c: FakeClient | undefined) => c?.requests.length;

  it("asked once per session, however many ask", async () => {
    const { s, clients } = await session([status(["other", CAP_ACCOUNT_HINTS])]);
    expect(await Promise.all([s.supports(CAP_ACCOUNT_HINTS), s.supports(CAP_ACCOUNT_HINTS), s.supports("nope")])).toEqual([true, true, false]);
    expect(await s.supports(CAP_ACCOUNT_HINTS)).toBe(true);
    expect(asked(clients[0])).toBe(1);
  });

  it("an app from before capabilities, a malformed list: false", async () => {
    for (const c of [undefined, "account_hints", { account_hints: true }, null, []]) {
      const { s } = await session([status(c)]);
      expect(await s.supports(CAP_ACCOUNT_HINTS)).toBe(false);
    }
  });

  it("no answer is no, and asked again next time; another session is asked anew", async () => {
    let fails = true;
    const { s, clients } = await session([
      (r) => (fails ? new BridgeAppError("internal", "x") : status([CAP_ACCOUNT_HINTS])(r)),
      status(),
    ]);
    expect(await s.supports(CAP_ACCOUNT_HINTS)).toBe(false);
    fails = false;
    expect(await s.supports(CAP_ACCOUNT_HINTS)).toBe(true);
    // The app was replaced by an older one: what the first stated does not hold.
    clients[0]?.drop();
    expect(await s.supports(CAP_ACCOUNT_HINTS)).toBe(false);
    expect(asked(clients[1])).toBe(1);
  });
});
