import { beforeEach, describe, expect, it, vi } from "vitest";
import { BridgeError } from "../../src/bridge/bytes";
import { BridgeAppError } from "../../src/bridge/client";
import { createBackground } from "../../src/background/app";
import { PREFERRED_VAULT_KEY } from "../../src/background/history";
import { HISTORY_KEY, resetGeneratorHistoryForTests } from "../../src/background/popup";
import { CAP_ACCOUNT_HINTS } from "../../src/background/session";
import { MemoryPairingStore, Store } from "../../src/background/store";
import { type Answer, FakeClient, record } from "./fake-client";
import { FakeExt, NO_REPLY, csSender, uiSender } from "./fake-ext";

const SITE = "https://atlas-cloud.test";

beforeEach(() => resetGeneratorHistoryForTests());

const summary = (id: string, kind = "login") => ({
  item_id: id,
  vault_id: "v1",
  vault_name: "Personnel",
  title: "Atlas Cloud",
  subtitle: "alex@atlas.dev",
  kind,
  icon_letter: "A",
  icon_color: "#14532D",
  has_password: true,
  has_totp: true,
  methods: [],
  match: "domain",
});

const answer: Answer = (r) => {
  switch (r.op) {
    case "status":
      return { locked: false, account: "alex@atlas.dev", vaults: 2 };
    case "list_for_origin":
      return { items: [summary("it_01")] };
    case "search":
      return { items: [summary("it_02"), summary("card_1", "card")] };
    case "reveal":
      return { value: "pw-1" };
    case "totp":
      return { code: "703083", remaining: 27 };
    case "fill_login":
      return { username: "alex@atlas.dev", password: "pw-1" };
    case "generate":
      return { password: `gen-${(r.recipe as { kind: string }).kind}`, entropy_bits: 80 };
    default:
      return {};
  }
};

const analysis = (forms: unknown[]) => ({ url: `${SITE}/login`, forms, captcha: false, push: false, providerButtons: [], accountChooser: [] });

const STATUS_OK = { locked: false, account: "alex@atlas.dev", vaults: 2 };

async function setup(
  a: Answer = answer,
  opts: { paired?: boolean; openError?: Error; pair?: ConstructorParameters<typeof FakeClient>[2]; appDown?: boolean } = {},
) {
  const ext = new FakeExt();
  const pairings = new MemoryPairingStore();
  if (opts.paired !== false) await new Store(ext, pairings).setPairing(record());
  const opened = { n: 0 };
  const client = new FakeClient(
    a,
    async () => {
      if (opts.openError) throw opts.openError;
    },
    // By default the app is there but does not vouch for this browser.
    opts.pair ??
      (async () => {
        throw new BridgeError("host", "refused", "not_allowed");
      }),
  );
  const bg = createBackground(ext, {
    pairings,
    // Not running until the launch link opens it.
    newClient: () =>
      opts.appDown && opened.n === 0
        ? new FakeClient(answer, async () => {
            throw new BridgeError("transport", "Specified native messaging host not found.");
          })
        : client,
    sleep: async () => undefined,
    now: () => 42,
    openApp: async () => {
      opened.n++;
      return true;
    },
  });
  bg.install();
  ext.setFrame(7, 0, `${SITE}/login`, "doc-1");
  ext.activeTab = { id: 7, url: `${SITE}/login` };
  const popup = uiSender("popup.html");
  const send = (m: unknown) => ext.send(m, popup);
  const reportForms = (forms: unknown[]) =>
    ext.send({ type: "page_analysis", analysis: analysis(forms) }, csSender(`${SITE}/login`, 7, 0, { documentId: "doc-1" }));
  return { ext, client, bg, send, reportForms, pairings, opened };
}

describe("popup background", () => {
  it("Déverrouiller dans Cléon with the app running: the unlock alone, Touch ID over the browser", async () => {
    const { send, client, opened } = await setup();
    expect(await send({ type: "popup_unlock" })).toHaveProperty("ok");
    // The launch link would bring the window forward before Touch ID: the app does it only when refused.
    expect(opened.n).toBe(0);
    // Over a page: the unlock names its origin (the tab's top frame).
    expect(client.requests.at(-1)).toEqual({ op: "unlock", origin: SITE });
  });

  it("Déverrouiller dans Cléon with the app not running: the launch link opens it, then the unlock goes", async () => {
    const { send, client, opened } = await setup(answer, { appDown: true });
    expect(await send({ type: "popup_unlock" })).toHaveProperty("ok");
    expect(opened.n).toBe(1);
    expect(client.requests.at(-1)).toEqual({ op: "unlock", origin: SITE });
  });

  it("Déverrouiller dans Cléon with no page to fill in front (a browser page, plain http): the unlock names no origin", async () => {
    const { ext, send, client } = await setup();
    for (const tab of [null, { id: 7, url: "chrome://extensions/" }, { id: 7, url: "http://atlas.dev/login" }]) {
      ext.activeTab = tab;
      expect(await send({ type: "popup_unlock" })).toHaveProperty("ok");
      expect(client.requests.at(-1)).toEqual({ op: "unlock" });
    }
    ext.activeTab = { id: 7, url: "http://127.0.0.1:8080/login" };
    await send({ type: "popup_unlock" });
    expect(client.requests.at(-1)).toEqual({ op: "unlock", origin: "http://127.0.0.1:8080" });
  });

  it("suggestions for the active tab origin, from the browser", async () => {
    const { send, client } = await setup();
    expect(await send({ type: "popup_suggestions" })).toEqual({ ok: { domain: "atlas-cloud.test", items: [summary("it_01")] } });
    // The salt goes to the page with the plan's request; the list itself is asked as before.
    expect(client.requests.filter((r) => r.op !== "fill_salt")).toEqual([{ op: "list_for_origin", ctx: "popup", origin: SITE }]);
  });

  describe("the vault first in this profile", () => {
    const vaults = [
      { id: "v1", name: "Personnel", color: null },
      { id: "v2", name: "Atlas", color: "#34C759", account: "alex@atlas.dev", shared: true },
    ];
    const ranking: Answer = (r) => (r.op === "status" ? { ...STATUS_OK, capabilities: [CAP_ACCOUNT_HINTS] } : r.op === "vaults" ? { vaults } : answer(r));
    const listed = [{ id: "v1", name: "Personnel" }, { id: "v2", name: "Atlas", account: "alex@atlas.dev" }];
    const told = (client: FakeClient) => client.history.filter((r) => r.op === "client_info").map((r) => r.preferred_vault);

    it("lists the app's vaults; a pick is kept in this profile and told at once, Auto takes it back", async () => {
      const { ext, send, client } = await setup(ranking);
      expect(await send({ type: "popup_profile_vaults" })).toEqual({ ok: { vaults: listed, preferred: null } });
      expect(await send({ type: "popup_prefer_vault", vaultId: "v2" })).toEqual({ ok: { vaults: listed, preferred: "v2" } });
      expect(await ext.storage.local.get(PREFERRED_VAULT_KEY)).toEqual({ [PREFERRED_VAULT_KEY]: "v2" });
      expect(await send({ type: "popup_profile_vaults" })).toEqual({ ok: { vaults: listed, preferred: "v2" } });
      expect(await send({ type: "popup_prefer_vault", vaultId: null })).toEqual({ ok: { vaults: listed, preferred: null } });
      expect(await ext.storage.local.get(PREFERRED_VAULT_KEY)).toEqual({});
      expect(told(client)).toEqual(["v2", undefined]);
    });

    it("an app that cannot rank by vault: no list, and nothing about it on the wire", async () => {
      const { ext, send, client } = await setup();
      expect(await send({ type: "popup_profile_vaults" })).toEqual({ ok: { vaults: [], preferred: null } });
      expect(await send({ type: "popup_prefer_vault", vaultId: "v2" })).toEqual({ err: "not_found" });
      expect(await ext.storage.local.get(PREFERRED_VAULT_KEY)).toEqual({});
      expect(client.requests.some((r) => r.op === "vaults")).toBe(false);
      expect(JSON.stringify([...client.requests, ...client.history])).not.toContain("preferred_vault");
    });

    it("a vault that is gone reads as Auto, an id the app does not list is refused", async () => {
      const { ext, send } = await setup(ranking);
      await ext.storage.local.set({ [PREFERRED_VAULT_KEY]: "v9" });
      expect(await send({ type: "popup_profile_vaults" })).toEqual({ ok: { vaults: listed, preferred: null } });
      expect(await send({ type: "popup_prefer_vault", vaultId: "v9" })).toEqual({ err: "not_found" });
      expect(await send({ type: "popup_prefer_vault", vaultId: "x".repeat(4096) })).toBe(NO_REPLY);
      expect(await send({ type: "popup_prefer_vault" })).toBe(NO_REPLY);
    });
  });

  it("no suggestions on a non-HTTPS tab", async () => {
    const { ext, send, client } = await setup();
    ext.activeTab = { id: 7, url: "http://atlas-cloud.test/login" };
    expect(await send({ type: "popup_suggestions" })).toEqual({ ok: { domain: null, items: [] } });
    ext.activeTab = { id: 7, url: "chrome://settings" };
    expect(await send({ type: "popup_suggestions" })).toEqual({ ok: { domain: null, items: [] } });
    expect(client.requests).toEqual([]);
  });

  it("item, reveal and totp only for items the popup was shown", async () => {
    const { send, client } = await setup();
    expect(await send({ type: "popup_item", itemId: "it_01" })).toEqual({ err: "not_found" });
    await send({ type: "popup_suggestions" });
    await send({ type: "popup_search", query: "atlas" });
    expect(await send({ type: "popup_item", itemId: "it_01" })).toEqual({ ok: { summary: summary("it_01"), website: SITE } });
    expect(await send({ type: "popup_item", itemId: "it_02" })).toEqual({ ok: { summary: summary("it_02") } });
    expect(await send({ type: "popup_reveal", itemId: "it_01" })).toEqual({ ok: { value: "pw-1" } });
    expect(await send({ type: "popup_totp", itemId: "it_01" })).toEqual({ ok: { code: "703083", remaining: 27 } });
    expect(client.requests.slice(-2)).toEqual([
      { op: "reveal", ctx: "popup", item_id: "it_01", field: "password" },
      { op: "totp", ctx: "popup", item_id: "it_01" },
    ]);
  });

  it("Remplir fills the active tab's top frame, never a target named by the popup", async () => {
    const { ext, send, client, reportForms } = await setup();
    await send({ type: "popup_suggestions" });
    expect(await send({ type: "popup_fill", itemId: "it_01" })).toEqual({ err: "no_form" });
    await reportForms([{ ref: "f1", kind: "login", fields: [{ ref: "e1", role: "username" }, { ref: "e2", role: "current_password" }] }]);
    expect(await send({ type: "popup_fill", itemId: "it_01", tabId: 99, origin: "https://evil.test" })).toEqual({
      ok: { domain: "atlas-cloud.test" },
    });
    expect(client.requests.filter((r) => (r as { op?: string }).op === "fill_login").at(-1)).toEqual({
      op: "fill_login",
      ctx: "popup",
      item_id: "it_01",
      origin: SITE,
      fields: ["username", "password"],
    });
    expect(ext.sentToTabs.at(-1)).toMatchObject({ tabId: 7, options: { documentId: "doc-1" }, message: { type: "fill", formRef: "f1" } });
  });

  it("Remplir refuses when the tab navigated elsewhere since the analysis", async () => {
    const { ext, send, reportForms, client } = await setup();
    await send({ type: "popup_suggestions" });
    await reportForms([{ ref: "f1", kind: "login", fields: [{ ref: "e1", role: "username" }] }]);
    ext.activeTab = { id: 7, url: "https://evil.test/login" };
    expect(await send({ type: "popup_fill", itemId: "it_01" })).toEqual({ err: "no_form" });
    // Same origin but a new document: the fill pipeline refuses it.
    ext.activeTab = { id: 7, url: `${SITE}/login` };
    ext.setFrame(7, 0, `${SITE}/login`, "doc-2");
    expect(await send({ type: "popup_fill", itemId: "it_01" })).toEqual({ err: "origin_mismatch" });
    expect(client.requests.filter((r) => r.op === "fill_login")).toEqual([]);
  });

  it("generator: recipe kinds, history of 20 in memory, cleared on locked", async () => {
    let locked = false;
    const { ext, send } = await setup((r) => (r.op === "list_for_origin" && locked ? new BridgeAppError("locked", "x") : answer(r)));
    expect(await send({ type: "popup_generate", kind: "random", length: 24, symbols: true })).toEqual({
      ok: { password: "gen-random", entropy_bits: 80 },
    });
    for (let i = 0; i < 25; i++) await send({ type: "popup_generate", kind: "pin" });
    const h = (await send({ type: "popup_history" })) as { ok: { entries: unknown[] } };
    expect(h.ok.entries).toHaveLength(20);
    expect(h.ok.entries[0]).toEqual({ password: "gen-pin", kind: "pin", at: 42 });
    expect(ext.session.data.has(HISTORY_KEY)).toBe(false);
    locked = true;
    expect(await send({ type: "popup_suggestions" })).toEqual({ err: "locked" });
    expect(ext.session.data.has(HISTORY_KEY)).toBe(false);
    expect(await send({ type: "popup_history" })).toEqual({ ok: { entries: [] } });
    expect(await send({ type: "popup_generate", kind: "smart", length: 2 })).toBe((await import("./fake-ext")).NO_REPLY);
  });

  it("status locked clears the history too", async () => {
    const { ext, send } = await setup((r) => (r.op === "status" ? { locked: true, account: "alex@atlas.dev", vaults: 2 } : answer(r)));
    await send({ type: "popup_generate", kind: "memorable" });
    expect(await send({ type: "popup_history" })).toMatchObject({ ok: { entries: [{ kind: "memorable" }] } });
    await send({ type: "popup_status" });
    expect(await send({ type: "popup_history" })).toEqual({ ok: { entries: [] } });
    expect(ext.session.data.has(HISTORY_KEY)).toBe(false);
  });

  it("generator Remplir targets a new password form", async () => {
    const { send, reportForms, ext } = await setup();
    await reportForms([{ ref: "f9", kind: "signup", fields: [{ ref: "e1", role: "new_password" }] }]);
    expect(await send({ type: "popup_fill_generated", password: "gen-smart" })).toEqual({ ok: { domain: "atlas-cloud.test" } });
    expect(ext.sentToTabs.at(-1)?.message).toEqual({
      type: "fill",
      origin: SITE,
      formRef: "f9",
      values: { new_password: "gen-smart", confirm_password: "gen-smart" },
    });
  });

  it("generator Remplir makes the password for the form's rules and saves a signup pending", async () => {
    const pending: Answer = (r) =>
      r.op === "vaults" ? { vaults: [{ id: "v1", name: "Perso", color: null }] } : r.op === "save_login" ? { item_id: "it_new" } : answer(r);
    const { send, reportForms, ext, client } = await setup(pending);
    ext.tabReply = (_t, m) =>
      (m as { type?: string }).type === "password_context" ? { ok: true, context: { rules: ["maxlength: 16;"], max_length: 16 }, has_pattern: false } : undefined;
    await reportForms([{ ref: "f9", kind: "signup", fields: [{ ref: "e1", role: "new_password" }] }]);
    expect(await send({ type: "popup_fill_generated", password: "preview-pw" })).toEqual({ ok: { domain: "atlas-cloud.test" } });
    // The page's context went with the request, from the popup.
    const gen = client.requests.find((r) => r.op === "generate");
    expect(gen).toMatchObject({ ctx: "popup", origin: SITE, recipe: { kind: "smart", context: { rules: ["maxlength: 16;"], max_length: 16 } } });
    // The fill holds the password made for the form, never the preview.
    expect(ext.sentToTabs.at(-1)?.message).toMatchObject({ type: "fill", values: { new_password: "gen-smart" } });
    expect(client.requests.find((r) => r.op === "save_login")).toMatchObject({ password: "gen-smart", tags: ["onepass:pending"] });
  });

  it("generator Remplir on a change-password form saves nothing pending", async () => {
    const { send, reportForms, client } = await setup();
    await reportForms([{ ref: "f9", kind: "change_password", fields: [{ ref: "e1", role: "new_password" }] }]);
    expect(await send({ type: "popup_fill_generated", password: "preview-pw" })).toEqual({ ok: { domain: "atlas-cloud.test" } });
    expect(client.requests.filter((r) => r.op === "save_login" || r.op === "vaults")).toEqual([]);
  });

  it("unpaired is reported even with a stored record the host no longer knows", async () => {
    const { send } = await setup(answer, { openError: new BridgeAppError("unknown_pairing", "gone") });
    expect(await send({ type: "popup_status" })).toEqual({ err: "unpaired" });
    const fresh = await setup(answer, { paired: false });
    expect(await fresh.send({ type: "popup_status" })).toEqual({ err: "unpaired" });
  });

  it("a browser the app vouches for pairs on the first status, which says connected once", async () => {
    const asked: unknown[] = [];
    const { send, pairings } = await setup(answer, {
      paired: false,
      pair: async (_cb, opts) => {
        asked.push(opts);
        return record();
      },
    });
    expect(await send({ type: "popup_status" })).toEqual({ ok: { ...STATUS_OK, connected: true } });
    expect(asked).toEqual([{ auto: true }]);
    expect(pairings.value).toBeDefined();
    expect(await send({ type: "popup_status" })).toEqual({ ok: STATUS_OK });
  });

  it("a refused automatic pairing leaves the manual pairing, and the button asks again", async () => {
    let calls = 0;
    const { send } = await setup(answer, {
      paired: false,
      pair: async () => {
        calls++;
        throw new BridgeError("host", "refused", "not_allowed");
      },
    });
    expect(await send({ type: "popup_status" })).toEqual({ err: "unpaired" });
    // The background waits before asking the app again; the button does not.
    expect(await send({ type: "popup_status" })).toEqual({ err: "unpaired" });
    expect(calls).toBe(1);
    expect(await send({ type: "popup_pair_auto" })).toEqual({ ok: { paired: false } });
    expect(calls).toBe(2);
  });

  it("Oublier cet appairage drops the record, the items shown and the history", async () => {
    const { ext, send, pairings, client } = await setup();
    await send({ type: "popup_suggestions" });
    await send({ type: "popup_generate", kind: "pin" });
    expect(await send({ type: "popup_item", itemId: "it_01" })).toMatchObject({ ok: { summary: { item_id: "it_01" } } });
    expect(await send({ type: "popup_forget" })).toEqual({ ok: {} });
    expect(pairings.value).toBeUndefined();
    expect(await send({ type: "popup_history" })).toEqual({ ok: { entries: [] } });
    expect(ext.session.data.has(HISTORY_KEY)).toBe(false);
    expect(await send({ type: "popup_item", itemId: "it_01" })).toEqual({ err: "not_found" });
    expect(client.closed).toBe(true);
    expect(await send({ type: "popup_status" })).toEqual({ err: "unpaired" });
  });

  it("locked forgets the items the popup was shown", async () => {
    let locked = false;
    const { send } = await setup((r) => (r.op === "reveal" && locked ? new BridgeAppError("locked", "x") : answer(r)));
    await send({ type: "popup_suggestions" });
    locked = true;
    expect(await send({ type: "popup_reveal", itemId: "it_01" })).toEqual({ err: "locked" });
    expect(await send({ type: "popup_item", itemId: "it_01" })).toEqual({ err: "not_found" });
  });
});

describe("generator history memory hygiene (security hardening 6.3)", () => {
  it("never writes the history to storage.session or storage.local", async () => {
    const { ext, send } = await setup();
    await send({ type: "popup_generate", kind: "pin" });
    await send({ type: "popup_generate", kind: "smart" });
    const dump = JSON.stringify([...ext.session.data.entries(), ...ext.local.data.entries()]);
    expect(dump).not.toContain("gen-pin");
    expect(dump).not.toContain("gen-smart");
    expect(ext.session.data.has(HISTORY_KEY)).toBe(false);
  });

  it("removes an old storage.session history once at startup", async () => {
    const ext = new FakeExt();
    await ext.session.set({ [HISTORY_KEY]: [{ password: "old-secret", kind: "pin", at: 1 }] });
    const pairings = new MemoryPairingStore();
    createBackground(ext, { pairings, newClient: () => new FakeClient(answer), sleep: async () => undefined, now: () => 42 });
    await new Promise((r) => setTimeout(r, 0));
    expect(ext.session.data.has(HISTORY_KEY)).toBe(false);
  });

  it("generator_history_survives_restart_as_empty", async () => {
    const mk = async () => {
      const mod = await import("../../src/background/popup");
      const { FakeArea } = await import("./fake-ext");
      return new mod.PopupBackend({
        ext: {} as never,
        area: new FakeArea(),
        session: { request: (async () => ({ password: "gen-x", entropy_bits: 1 })) as never, onLocked: () => undefined },
        pairing: {} as never,
        filler: {} as never,
        analyses: {} as never,
      });
    };
    const before = await mk();
    await before.generate("pin");
    expect((await before.history()).entries).toHaveLength(1);
    // Service worker restart: the module is evaluated again.
    vi.resetModules();
    const after = await mk();
    await expect(after.history()).resolves.toEqual({ entries: [] });
  });
});
