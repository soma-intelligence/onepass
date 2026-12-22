import { describe, expect, it, vi } from "vitest";
import { AUTO_PILL_KEY, AUTO_PILL_NEVER_KEY } from "../../src/shared/auto-pill";
import type { UiToBg } from "../../src/shared/messages";
import { UNLOCK_WAIT_TRIES } from "../../src/ui/components";
import { CLIPBOARD_CLEAR_MS, GENERATOR_TYPES, SEARCH_MAX, mountPopup } from "../../src/ui/popup";
import { FakeWorker, ManualTimers, type Reply, button, login, root, text } from "./helpers";


const STATUS = { locked: false, account: "alex@atlas.dev", vaults: 2 };
const items = [login("it_01", { has_totp: true }), login("id_01", { kind: "identity", title: "Alex Martin", subtitle: "Identité", has_password: false })];

function worker(over: (m: UiToBg) => Reply | null = () => null) {
  return new FakeWorker((m) => {
    const x = over(m);
    if (x) return x;
    switch (m.type) {
      case "popup_status":
        return { ok: STATUS };
      case "popup_suggestions":
        return { ok: { domain: "atlas-cloud.test", items } };
      case "popup_item": {
        const s = items.find((i) => i.item_id === m.itemId)!;
        return { ok: { summary: s, website: "https://atlas-cloud.test" } };
      }
      case "popup_reveal":
        return { ok: { value: "pw-Secret-1" } };
      case "popup_totp":
        return { ok: { code: "703083", remaining: 2 } };
      case "popup_fill":
      case "popup_fill_generated":
        return { ok: { domain: "atlas-cloud.test" } };
      case "popup_search":
        return { ok: { items: [login("it_09", { title: "GitHub (Atlas)" })] } };
      case "popup_generate":
        return { ok: { password: m.kind === "pin" ? "482913" : "abcd7e.XYZ.wxyz4kq", entropy_bits: 90 } };
      case "popup_history":
        return { ok: { entries: [{ password: "old-Pass-1", kind: "random", at: 1 }] } };
      case "popup_pair_auto":
        // The app does not vouch for this browser: the code is shown.
        return { ok: { paired: false } };
      case "popup_pair_start":
        return { ok: { sas: "123 456" } };
      default:
        return { ok: {} };
    }
  });
}

function setup(w = worker()) {
  const r = root();
  const timers = new ManualTimers();
  const copied: string[] = [];
  const handle = mountPopup(r, { send: w.send, timers, copy: async (t) => void copied.push(t) });
  return { r, w, timers, handle, copied };
}

describe("popup", () => {
  it("a save prompt that left by itself waits here: Save sends the decision, the row goes", async () => {
    const id = "AbCdEfGhIjKlMnOpQrStUw";
    const w = worker((m) =>
      m.type === "popup_pending"
        ? { ok: { pending: [{ id, origin: "https://linear.app", site: "linear.app", username: "alex.new@atlas.dev", status: "new" }] } }
        : m.type === "popup_pending_decide"
          ? { ok: { outcome: "saved", vault: "Personnel" } }
          : null,
    );
    const { r, handle } = setup(w);
    await handle.ready;
    expect(text(r)).toContain("Enregistrer le login pour linear.app ?");
    expect(text(r)).toContain("alex.new@atlas.dev");
    button(r, "Enregistrer").click();
    await handle.settled();
    expect(w.sent.find((m) => m.type === "popup_pending_decide")).toEqual({ type: "popup_pending_decide", id, decision: "save" });
    expect(text(r)).not.toContain("Enregistrer le login pour linear.app ?");
  });

  it("rows name their account when the host says several accounts answer, and mark an associated site", async () => {
    const w = worker((m) =>
      m.type === "popup_suggestions"
        ? { ok: { domain: "atlas-cloud.test", items: [login("it_01", { account: "Soma Labs", associated: true }), login("it_02", { title: "Other" })] } }
        : null,
    );
    const { r, handle } = setup(w);
    await handle.ready;
    const rows = [...r.querySelectorAll("button.row")];
    expect(rows[0]!.getAttribute("aria-label")).toBe("Atlas Cloud, alex@atlas.dev, Soma Labs, Site associé");
    expect(rows[0]!.textContent).toContain("Soma Labs");
    expect(rows[0]!.textContent).toContain("Site associé");
    expect(rows[1]!.textContent).not.toContain("Site associé");
    expect(r.querySelectorAll(".row-account")).toHaveLength(1);
  });

  it("unpaired: Appairer avec Cléon, then the code and its two buttons", async () => {
    const w = worker((m) => (m.type === "popup_status" ? { err: "unpaired" } : null));
    const { r, handle } = setup(w);
    await handle.ready;
    expect(text(r)).toContain("Cléon n'est pas appairé");
    button(r, "Appairer avec Cléon").click();
    await handle.settled();
    expect(text(r)).toContain("123 456");
    expect(button(r, "Les codes sont identiques")).toBeTruthy();
    expect(button(r, "Annuler")).toBeTruthy();
    button(r, "Annuler").click();
    await handle.settled();
    expect(w.types()).toContain("popup_pair_cancel");
    expect(text(r)).toContain("Appairer avec Cléon");
  });

  it("re-pairing is offered on unpaired even when a record exists, and approval reloads", async () => {
    // The worker holds a record the host no longer knows: it answers `unpaired`.
    let paired = false;
    const w = worker((m) => {
      if (m.type === "popup_status" && !paired) return { err: "unpaired" };
      if (m.type === "popup_pair_approve") {
        paired = true;
        return { ok: {} };
      }
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    button(r, "Appairer avec Cléon").click();
    await handle.settled();
    button(r, "Les codes sont identiques").click();
    await handle.settled();
    // Each load sends its three reads together; the list's two are used only on an open vault.
    expect(w.types()).toEqual([
      "popup_status",
      "popup_suggestions",
      "popup_pending",
      "popup_pair_auto",
      "popup_pair_start",
      "popup_pair_approve",
      "popup_status",
      "popup_suggestions",
      "popup_pending",
      // The idle view's setting, on the open vault.
      "popup_profile_vaults",
    ]);
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
  });

  it("a browser the app vouches for connects from the button without a code", async () => {
    let paired = false;
    let toastShown = false;
    const w = worker((m) => {
      if (m.type === "popup_status" && !paired) return { err: "unpaired" };
      if (m.type === "popup_status" && !toastShown) {
        toastShown = true;
        return { ok: { ...STATUS, connected: true } };
      }
      if (m.type === "popup_pair_auto") {
        paired = true;
        return { ok: { paired: true } };
      }
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    button(r, "Appairer avec Cléon").click();
    await handle.settled();
    expect(w.types()).not.toContain("popup_pair_start");
    expect(text(r)).not.toContain("123 456");
    expect(text(r)).toContain("Connectée à Cléon");
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
  });

  it("locked: the app comes forward, the popup waits for the unlock and loads by itself", async () => {
    let locked = true;
    const w = worker((m) => {
      if (m.type === "popup_status") return { ok: { ...STATUS, locked } };
      if (m.type === "popup_unlock") return { ok: { locked: true } };
      return null;
    });
    const { r, handle, timers } = setup(w);
    await handle.ready;
    button(r, "Déverrouiller dans Cléon").click();
    await handle.settled();
    expect(text(r)).toContain("Déverrouille Cléon pour continuer");
    timers.runTimeouts();
    await handle.settled();
    expect(text(r)).toContain("Déverrouille Cléon pour continuer");
    locked = false;
    timers.runTimeouts();
    await handle.settled();
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
    expect(w.types().filter((t) => t === "popup_unlock")).toHaveLength(1);
  });

  it("IOSSAF-01 (iOS): locked, the popup is the unlock sheet; Face ID once by itself, then the list", async () => {
    let locked = true;
    const w = worker((m) => {
      if (m.type === "popup_status") return { ok: { ...STATUS, locked } };
      if (m.type === "popup_vault") return { ok: { locked: true, account: "Camille", biometry: "faceID" } };
      if (m.type === "popup_unlock_biometric") {
        locked = false;
        return { ok: { locked: false, account: "Camille", biometry: "faceID" } };
      }
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    await handle.settled();
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
    expect(w.types().filter((t) => t === "popup_unlock_biometric")).toHaveLength(1);
    // Never the app's button on iOS.
    expect(w.types()).not.toContain("popup_unlock");
  });

  it("IOSSAF-01 (iOS): a cancelled Face ID stays; the master password opens", async () => {
    let locked = true;
    const w = worker((m) => {
      if (m.type === "popup_status") return { ok: { ...STATUS, locked } };
      if (m.type === "popup_vault") return { ok: { locked: true, account: "Camille", biometry: "faceID" } };
      if (m.type === "popup_unlock_biometric") return { ok: { locked: true, account: "Camille", biometry: "faceID", error: "cancelled" } };
      if (m.type === "popup_unlock_password") {
        locked = false;
        return { ok: { locked: false, account: "Camille", biometry: "faceID" } };
      }
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    await handle.settled();
    expect(text(r)).toContain("Camille");
    expect(text(r)).not.toContain("Déverrouille l'app");
    const input = r.querySelector<HTMLInputElement>("input[type=password]")!;
    input.value = "bon-mot-de-passe";
    r.querySelector("form")!.dispatchEvent(new Event("submit", { cancelable: true }));
    await handle.settled();
    expect(input.value).toBe("");
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
    expect(w.types().filter((t) => t === "popup_unlock_biometric")).toHaveLength(1);
  });

  it("locked: after 90 s without unlock, the button comes back", async () => {
    const w = worker((m) => {
      if (m.type === "popup_status") return { ok: { ...STATUS, locked: true } };
      if (m.type === "popup_unlock") return { ok: { locked: true } };
      return null;
    });
    const { r, handle, timers } = setup(w);
    await handle.ready;
    button(r, "Déverrouiller dans Cléon").click();
    await handle.settled();
    for (let i = 0; i < UNLOCK_WAIT_TRIES - 1; i++) {
      timers.runTimeouts();
      await handle.settled();
    }
    // Still waiting just before the shared deadline.
    expect(text(r)).toContain("Déverrouille Cléon pour continuer");
    timers.runTimeouts();
    await handle.settled();
    expect(text(r)).toContain("Cléon est verrouillé");
    expect(button(r, "Déverrouiller dans Cléon")).toBeTruthy();
    expect(w.types().filter((t) => t === "popup_status").length).toBeLessThanOrEqual(UNLOCK_WAIT_TRIES + 2);
  });

  it("locked: Déverrouiller dans Cléon", async () => {
    let locked = true;
    const w = worker((m) => {
      if (m.type === "popup_status") return { ok: { ...STATUS, locked } };
      if (m.type === "popup_unlock") {
        locked = false;
        return { ok: { locked: false } };
      }
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    expect(text(r)).toContain("Cléon est verrouillé");
    button(r, "Déverrouiller dans Cléon").click();
    await handle.settled();
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
  });

  it("Oublier cet appairage: confirmation, then the unpaired state", async () => {
    let paired = true;
    const w = worker((m) => {
      if (m.type === "popup_status" && !paired) return { err: "unpaired" };
      if (m.type === "popup_forget") {
        paired = false;
        return { ok: {} };
      }
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    button(r, "Oublier cet appairage").click();
    await handle.settled();
    expect(r.querySelector("[role=alertdialog] h2")?.textContent).toBe("Oublier cet appairage ?");
    expect(text(r)).toContain("Il faudra appairer à nouveau.");
    expect(w.types()).not.toContain("popup_forget");
    button(r, "Annuler").click();
    await handle.settled();
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
    button(r, "Oublier cet appairage").click();
    await handle.settled();
    button(r, "Oublier").click();
    await handle.settled();
    expect(w.types().filter((t) => t === "popup_forget")).toHaveLength(1);
    expect(text(r)).toContain("Cléon n'est pas appairé");
    expect(button(r, "Appairer avec Cléon")).toBeTruthy();
  });

  it("the account chip names the account; its menu holds Oublier cet appairage; Escape closes it", async () => {
    const { r, handle } = setup();
    await handle.ready;
    const chip = r.querySelector<HTMLButtonElement>("button.account")!;
    const menu = r.querySelector<HTMLElement>("[role=menu]")!;
    expect(chip.getAttribute("aria-label")).toBe(STATUS.account);
    expect(menu.hidden).toBe(true);
    chip.click();
    expect(menu.hidden).toBe(false);
    expect(chip.getAttribute("aria-expanded")).toBe("true");
    expect(r.querySelector("[role=alertdialog]")).toBeNull();
    const item = menu.querySelector<HTMLElement>("[role=menuitem]")!;
    expect(document.activeElement).toBe(item);
    item.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
    expect(menu.hidden).toBe(true);
    expect(document.activeElement).toBe(chip);
  });

  it("Annuler, or Escape, gives back the search, its results and the open item", async () => {
    const { r, handle, w } = setup();
    await handle.ready;
    const input = r.querySelector<HTMLInputElement>("input[type=search]")!;
    input.value = "atlas";
    r.querySelector<HTMLButtonElement>("button.row")!.click();
    await handle.settled();
    expect(r.querySelector(".pp-title h2")!.textContent).toBe("Atlas Cloud");
    const asked = w.sent.length;
    for (const leave of ["click", "Escape"]) {
      button(r, "Oublier cet appairage").click();
      const sheet = r.querySelector<HTMLElement>("[role=alertdialog]")!;
      expect(r.querySelector(".pp-body")!.hasAttribute("inert")).toBe(true);
      if (leave === "click") button(sheet, "Annuler").click();
      else sheet.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
      expect(r.querySelector("[role=alertdialog]")).toBeNull();
      expect(r.querySelector(".pp-body")!.hasAttribute("inert")).toBe(false);
      expect(r.querySelector("input[type=search]")).toBe(input);
      expect(input.value).toBe("atlas");
      expect(r.querySelector(".pp-title h2")!.textContent).toBe("Atlas Cloud");
      expect(r.querySelectorAll('.pp-list [aria-selected="true"]')).toHaveLength(1);
    }
    expect(w.sent.length).toBe(asked);
  });

  it("Oublier cet appairage is reachable while locked", async () => {
    const w = worker((m) => (m.type === "popup_status" ? { ok: { ...STATUS, locked: true } } : null));
    const { r, handle } = setup(w);
    await handle.ready;
    expect(text(r)).toContain("Cléon est verrouillé");
    button(r, "Oublier cet appairage").click();
    await handle.settled();
    button(r, "Annuler").click();
    await handle.settled();
    expect(text(r)).toContain("Cléon est verrouillé");
    button(r, "Oublier cet appairage").click();
    await handle.settled();
    button(r, "Oublier").click();
    await handle.settled();
    expect(w.types()).toContain("popup_forget");
    expect(text(r)).toContain("Appairer avec Cléon");
  });

  it("host missing: App Cléon introuvable", async () => {
    const { r, handle } = setup(worker((m) => (m.type === "popup_status" ? { err: "host_missing" } : null)));
    await handle.ready;
    expect(text(r)).toContain("App Cléon introuvable");
    expect(button(r, "Réessayer")).toBeTruthy();
  });

  it("host missing: Ouvrir Cléon asks the app to come forward, then the popup loads", async () => {
    let up = false;
    const w = worker((m) => {
      if (m.type === "popup_status") return up ? null : { err: "host_missing" };
      if (m.type === "popup_unlock") {
        up = true;
        return { ok: { locked: false } };
      }
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    button(r, "Ouvrir Cléon").click();
    await handle.settled();
    expect(w.types()).toContain("popup_unlock");
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
  });

  it("app not responding: says what to check, offers Ouvrir Cléon and Réessayer", async () => {
    const { r, handle, w } = setup(worker((m) => (m.type === "popup_status" ? { err: "timeout" } : m.type === "popup_unlock" ? { ok: { locked: true } } : null)));
    await handle.ready;
    expect(text(r)).toContain("L'app Cléon ne répond pas.");
    expect(text(r)).toContain("Vérifie que l'app Cléon est ouverte et déverrouillée, puis réessaie.");
    expect(button(r, "Réessayer")).toBeTruthy();
    button(r, "Ouvrir Cléon").click();
    await handle.settled();
    expect(w.types()).toContain("popup_unlock");
    expect(text(r)).toContain("Déverrouille Cléon pour continuer");
  });

  it("version mismatch: names the side to update", async () => {
    const cases: [string, string][] = [
      ["version_update_extension", "mets à jour l'extension depuis la boutique de ton navigateur"],
      ["version_update_app", "mets à jour l'app Cléon, puis réessaie."],
      ["version", "Mets à jour l'app Cléon et l'extension, puis réessaie."],
    ];
    for (const [code, help] of cases) {
      const { r, handle } = setup(worker((m) => (m.type === "popup_status" ? { err: code } : null)));
      await handle.ready;
      expect(text(r)).toContain("L'extension et l'app Cléon ne sont pas à la même version.");
      expect(text(r)).toContain(help);
      expect(button(r, "Réessayer")).toBeTruthy();
      expect(r.querySelector("button.btn-primary")!.textContent).toBe("Réessayer");
    }
  });

  it("suggestions for the domain with the site's icon, no extra note", async () => {
    const { r, handle } = setup();
    await handle.ready;
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
    expect(text(r)).not.toContain("Domaine vérifié");
    expect(r.querySelector("img.site-icon")!.getAttribute("src")).toBe("https://atlas-cloud.test/favicon.ico");
    expect(text(r)).toContain("Atlas Cloud");
    expect(text(r)).toContain("alex@atlas.dev");
    expect(r.querySelector("input[type=search]")!.getAttribute("placeholder")).toBe("Rechercher dans Cléon");
  });

  it("detail with masked password, reveal on click, TOTP countdown, Remplir toast", async () => {
    const { r, handle, w, timers } = setup();
    await handle.ready;
    button(r, "Atlas Cloud").click();
    await handle.settled();
    expect(text(r)).toContain("nom d’utilisateur");
    expect(r.querySelector(".pwd-value")!.textContent).toBe("••••••••••••");
    expect(text(r)).not.toContain("pw-Secret-1");
    expect(text(r)).toContain("703 083");
    expect(r.querySelector(".totp-left")!.textContent).toBe("2 s");
    expect(text(r)).toContain("site web");
    expect(text(r)).toContain("https://atlas-cloud.test");
    timers.tick();
    expect(r.querySelector(".totp-left")!.textContent).toBe("1 s");
    timers.tick();
    await handle.settled();
    expect(w.types().filter((t) => t === "popup_totp")).toHaveLength(2);
    button(r, "Afficher").click();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_reveal", itemId: "it_01" });
    expect(r.querySelector(".pwd-value")!.textContent).toBe("pw-Secret-1");
    button(r, "Masquer").click();
    await handle.settled();
    expect(r.querySelector(".pwd-value")!.textContent).toBe("••••••••••••");
    button(r, "Remplir").click();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_fill", itemId: "it_01" });
    expect(r.querySelector(".toast")!.textContent).toBe("Rempli sur atlas-cloud.test");
    timers.runTimeouts();
    expect(r.querySelector(".toast")).toBeNull();
  });

  it("a refused fill shows a French sentence", async () => {
    const { r, handle } = setup(worker((m) => (m.type === "popup_fill" ? { err: "no_form" } : null)));
    await handle.ready;
    button(r, "Atlas Cloud").click();
    await handle.settled();
    button(r, "Remplir").click();
    await handle.settled();
    expect(r.querySelector(".toast")!.textContent).toBe("Aucun formulaire à remplir sur cette page.");
  });

  it("TOTP refresh does not stack while a request is in flight", async () => {
    let release: (() => void) | null = null;
    let calls = 0;
    const w = worker((m) => {
      if (m.type !== "popup_totp") return null;
      calls++;
      return null;
    });
    const base = w.answer;
    w.answer = (m) => {
      if (m.type === "popup_totp" && calls >= 1) {
        calls++;
        return new Promise((res) => (release = () => res({ ok: { code: "111222", remaining: 30 } })));
      }
      return base(m);
    };
    const { r, handle, timers } = setup(w);
    await handle.ready;
    button(r, "Atlas Cloud").click();
    await handle.settled();
    expect(calls).toBe(1);
    // remaining 2: two ticks reach 0 and start one refresh; more ticks while it hangs add nothing.
    timers.tick();
    timers.tick();
    timers.tick();
    timers.tick();
    await new Promise((res) => setTimeout(res, 0));
    expect(w.types().filter((t) => t === "popup_totp")).toHaveLength(2);
    release!();
    await new Promise((res) => setTimeout(res, 0));
    expect(text(r)).toContain("111 222");
    expect(r.querySelector(".totp-left")!.textContent).toBe("30 s");
  });

  it("search shows only the latest query's result", async () => {
    const releases: Record<string, () => void> = {};
    const w = worker();
    const base = w.answer;
    w.answer = (m) =>
      m.type === "popup_search"
        ? new Promise((res) => {
            releases[m.query] = () => res({ ok: { items: [login(`it_${m.query}`, { title: `Résultat ${m.query}` })] } });
          })
        : base(m);
    const { r, handle, timers } = setup(w);
    await handle.ready;
    const input = r.querySelector<HTMLInputElement>("input[type=search]")!;
    for (const q of ["gi", "git"]) {
      input.value = q;
      input.dispatchEvent(new Event("input"));
      timers.runTimeouts();
    }
    await new Promise((res) => setTimeout(res, 0));
    releases.git!();
    await new Promise((res) => setTimeout(res, 0));
    releases.gi!();
    await new Promise((res) => setTimeout(res, 0));
    expect(text(r)).toContain("Résultat git");
    expect(text(r)).not.toContain("Résultat gi ");
    expect([...r.querySelectorAll(".pp-list .t1")].map((e) => e.textContent)).toEqual(["Résultat git"]);
  });

  it("search", async () => {
    const { r, handle, w, timers } = setup();
    await handle.ready;
    const input = r.querySelector<HTMLInputElement>("input[type=search]")!;
    input.value = "git";
    input.dispatchEvent(new Event("input"));
    timers.runTimeouts();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_search", query: "git" });
    // The field takes any text; the worker gets what it accepts, never half a character.
    expect(input.hasAttribute("maxlength")).toBe(false);
    input.value = `${"a".repeat(SEARCH_MAX - 1)}\u{1F511}${"b".repeat(5_000)}`;
    input.dispatchEvent(new Event("input"));
    timers.runTimeouts();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_search", query: "a".repeat(SEARCH_MAX - 1) });
    // The title of the results, for screen readers only.
    expect(r.querySelector("h1.sr-only")!.textContent).toBe("Résultats");
    expect(text(r)).toContain("GitHub (Atlas)");
    input.value = "";
    input.dispatchEvent(new Event("input"));
    timers.runTimeouts();
    await handle.settled();
    expect(text(r)).toContain("Suggestions pour atlas-cloud.test");
  });

  it("generator: types, length, copy, fill, history", async () => {
    const { r, handle, w, copied } = setup();
    await handle.ready;
    r.querySelector<HTMLButtonElement>(".gen-toggle")!.click();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_generate", kind: "smart" });
    expect(text(r)).toContain("Générateur de mot de passe");
    expect(r.querySelector(".gen-out")!.textContent).toBe("abcd7e.XYZ.wxyz4kq");
    const select = r.querySelector<HTMLSelectElement>("select[aria-label='Type de mot de passe']")!;
    expect([...select.options].map((o) => [o.value, o.textContent])).toEqual(GENERATOR_TYPES.map((t) => [t.kind, t.label]));
    expect([...select.options].map((o) => o.textContent)).toEqual(["Recommandé", "Aléatoire", "Mémorisable", "Code PIN"]);
    select.value = "random";
    select.dispatchEvent(new Event("change"));
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_generate", kind: "random", length: 20, symbols: true });
    const range = r.querySelector<HTMLInputElement>("input[type=range]")!;
    range.value = "32";
    range.dispatchEvent(new Event("change"));
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_generate", kind: "random", length: 32, symbols: true });
    const sel2 = r.querySelector<HTMLSelectElement>("select[aria-label='Type de mot de passe']")!;
    sel2.value = "pin";
    sel2.dispatchEvent(new Event("change"));
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_generate", kind: "pin" });
    expect(r.querySelector("input[type=range]")).toBeNull();
    button(r, "Copier").click();
    await handle.settled();
    expect(copied).toEqual(["482913"]);
    button(r, "Remplir").click();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_fill_generated", password: "482913" });
    expect(r.querySelector(".toast")!.textContent).toBe("Rempli sur atlas-cloud.test");
    // Said by a live region that was there before it, outside the view.
    expect(r.querySelector(".toast")!.closest("[role=status][aria-live=polite]")!.closest(".pp")).toBeNull();
    button(r, "Historique du générateur").click();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_history" });
    expect(text(r)).toContain("old-Pass-1");
  });

  it("profile_select_saves", async () => {
    const stored = new Map<string, unknown>();
    const storage = {
      get: async (k: string) => (stored.has(k) ? { [k]: structuredClone(stored.get(k)) } : {}),
      set: async (items: Record<string, unknown>) => {
        for (const [k, v] of Object.entries(items)) stored.set(k, structuredClone(v));
      },
    };
    const r = root();
    const handle = mountPopup(r, { send: worker().send, timers: new ManualTimers(), storage });
    await handle.ready;
    r.querySelector<HTMLButtonElement>(".gen-toggle")!.click();
    await handle.settled();
    const profile = () => r.querySelector<HTMLSelectElement>("select[aria-label='Profil sur les sites']")!;
    expect([...profile().options].map((o) => [o.value, o.textContent])).toEqual([
      ["strong", "Fort"],
      ["readable", "Lisible"],
      ["custom", "Personnalisé"],
    ]);
    expect(profile().value).toBe("strong");
    expect(r.querySelector("input[type=range]")).toBeNull();
    profile().value = "readable";
    profile().dispatchEvent(new Event("change"));
    await handle.settled();
    expect(stored.get("generator_profile")).toBe("readable");
    profile().value = "custom";
    profile().dispatchEvent(new Event("change"));
    await handle.settled();
    expect(stored.get("generator_profile")).toEqual({ kind: "custom", length: 20, symbols: true });
    // Custom: the length slider and the symbols switch.
    const range = r.querySelector<HTMLInputElement>("input[type=range]")!;
    range.value = "40";
    range.dispatchEvent(new Event("change"));
    await handle.settled();
    expect(stored.get("generator_profile")).toEqual({ kind: "custom", length: 40, symbols: true });
    const symbols = r.querySelector<HTMLInputElement>("input[type=checkbox][aria-label='Symboles']")!;
    symbols.checked = false;
    symbols.dispatchEvent(new Event("change"));
    await handle.settled();
    expect(stored.get("generator_profile")).toEqual({ kind: "custom", length: 40, symbols: false });
    // A new popup reads it back.
    const r2 = root();
    const h2 = mountPopup(r2, { send: worker().send, timers: new ManualTimers(), storage });
    await h2.ready;
    r2.querySelector<HTMLButtonElement>(".gen-toggle")!.click();
    await h2.settled();
    expect(r2.querySelector<HTMLSelectElement>("select[aria-label='Profil sur les sites']")!.value).toBe("custom");
    expect(r2.querySelector<HTMLInputElement>("input[type=range]")!.value).toBe("40");
  });

  it("locked during use falls back to the locked view", async () => {
    const { r, handle } = setup(worker((m) => (m.type === "popup_item" ? { err: "locked" } : null)));
    await handle.ready;
    button(r, "Atlas Cloud").click();
    await handle.settled();
    expect(text(r)).toContain("Cléon est verrouillé");
  });

  it("renders data as text only", async () => {
    const w = worker((m) =>
      m.type === "popup_suggestions"
        ? { ok: { domain: "atlas-cloud.test", items: [login("it_x", { title: "<img src=x onerror=alert(1)>" })] } }
        : null,
    );
    const { r, handle } = setup(w);
    await handle.ready;
    // The only image is the site's icon: the title stays text.
    expect(r.querySelector("img:not(.site-icon)")).toBeNull();
    expect(text(r)).toContain("<img src=x onerror=alert(1)>");
  });
});

describe("popup: smart fill", () => {
  const planned = () =>
    worker((m) => {
      if (m.type === "popup_suggestions") {
        return { ok: { domain: "atlas-cloud.test", items, plan: { intent: "login", label: "tom@atlas.dev", steps: 2, mode: "chain" } } };
      }
      if (m.type === "popup_smart_fill") return { ok: { domain: "atlas-cloud.test" } };
      if (m.type === "popup_forget_site") return { ok: { domain: "atlas-cloud.test", items: 1 } };
      return null;
    });

  it("popup_shows_plan_line: one line with its Fill, the alternatives below", async () => {
    const { r, w, handle } = setup(planned());
    await handle.ready;
    const line = r.querySelector(".plan-line") as HTMLElement;
    expect(text(line.querySelector(".plan-text")!)).toBe("Se connecter en tant que tom@atlas.dev en 2 étapes");
    // The line sits above the list of suggestions.
    expect(line.nextElementSibling?.classList.contains("pp-list")).toBe(true);
    button(line, "Remplir").click();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_smart_fill" });
    expect(text(r)).toContain("Remplissage lancé sur atlas-cloud.test");
    // No item was picked: no item fill.
    expect(w.types()).not.toContain("popup_fill");
  });

  it("no plan: no line", async () => {
    const { r, handle } = setup();
    await handle.ready;
    expect(r.querySelector(".plan-line")).toBeNull();
  });

  it("popup_forget_site_calls_host: Oublier mes choix sur ce site", async () => {
    const { r, w, handle } = setup(planned());
    await handle.ready;
    button(r, "Oublier mes choix sur ce site").click();
    await handle.settled();
    expect(w.sent.at(-1)).toEqual({ type: "popup_forget_site" });
    expect(text(r)).toContain("Choix oubliés pour atlas-cloud.test");
  });

  it("a failed forget shows the error, never the success line", async () => {
    const w = worker((m) => {
      if (m.type === "popup_suggestions") {
        return { ok: { domain: "atlas-cloud.test", items, plan: { intent: "login", label: "tom@atlas.dev", steps: 2, mode: "chain" } } };
      }
      if (m.type === "popup_forget_site") return { err: "internal" };
      return null;
    });
    const { r, handle } = setup(w);
    await handle.ready;
    button(r, "Oublier mes choix sur ce site").click();
    await handle.settled();
    expect(text(r)).not.toContain("Choix oubliés");
  });

  it("the line's words for each intent, never an em dash", async () => {
    const { planText } = await import("../../src/ui/popup");
    const lines = [
      planText({ intent: "login", label: "tom@atlas.dev", steps: 1, mode: "chain" }),
      planText({ intent: "login", label: "", steps: 2, mode: "chain" }),
      planText({ intent: "login", label: "tom@atlas.dev", steps: 2, mode: "fill" }),
      planText({ intent: "login", label: "tom@atlas.dev", steps: 1, mode: "fill" }),
      planText({ intent: "otp", label: "Atlas", steps: 1, mode: "fill" }),
      planText({ intent: "signup", label: "", steps: 1, mode: "fill" }),
      planText({ intent: "reset", label: "tom", steps: 1, mode: "fill" }),
      planText({ intent: "checkout", label: "Visa", steps: 1, mode: "fill" }),
      planText({ intent: "address", label: "", steps: 1, mode: "fill" }),
    ];
    expect(lines).toEqual([
      "Se connecter en tant que tom@atlas.dev",
      "Se connecter",
      "Remplir l'identifiant de tom@atlas.dev",
      "Remplir l'identifiant et le mot de passe de tom@atlas.dev",
      "Remplir le code à usage unique",
      "Créer le compte avec un mot de passe généré",
      "Changer le mot de passe de tom",
      "Remplir le paiement avec Visa",
      "Remplir l'adresse",
    ]);
    for (const l of lines) expect(l).not.toContain(String.fromCharCode(0x2014));
  });
});

describe("popup clipboard (security review L2)", () => {
  /** Timers that remember each timeout's delay, so the clipboard clear can be fired alone. */
  class DelayTimers extends ManualTimers {
    readonly delays = new Map<number, number>();
    override setTimeout(fn: () => void, ms?: number) {
      const id = super.setTimeout(fn);
      this.delays.set(id, ms ?? 0);
      return id;
    }
    /** Fires the pending timeouts of exactly `ms`. */
    fire(ms: number) {
      for (const [id, fn] of [...this.timeouts]) {
        if (this.delays.get(id) !== ms) continue;
        this.timeouts.delete(id);
        fn();
      }
    }
    pending(ms: number) {
      return [...this.timeouts.keys()].filter((id) => this.delays.get(id) === ms).length;
    }
  }

  async function popup() {
    const r = root();
    const timers = new DelayTimers();
    const writes: string[] = [];
    const handle = mountPopup(r, { send: worker().send, timers, copy: async (t) => void writes.push(t) });
    await handle.ready;
    return { r, timers, writes, handle };
  }
  const click = async (p: Awaited<ReturnType<typeof popup>>, el: HTMLButtonElement) => {
    el.click();
    await p.handle.settled();
  };
  const byLabel = (r: HTMLElement, label: string) => r.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`)!;

  it("follows the app: 90 s", () => {
    expect(CLIPBOARD_CLEAR_MS).toBe(90_000);
  });

  it("clears a copied password after CLIPBOARD_CLEAR_MS, without ever reading the clipboard", async () => {
    const read = vi.fn();
    Object.defineProperty(navigator, "clipboard", { value: { readText: read }, configurable: true });
    const p = await popup();
    await click(p, p.r.querySelector<HTMLButtonElement>(".gen-toggle")!);
    await click(p, button(p.r, "Copier"));
    expect(p.writes).toEqual(["abcd7e.XYZ.wxyz4kq"]);
    p.timers.fire(CLIPBOARD_CLEAR_MS);
    expect(p.writes).toEqual(["abcd7e.XYZ.wxyz4kq", ""]);
    expect(read).not.toHaveBeenCalled();
  });

  it("a username copied after the password cancels the clear (the clipboard holds the username)", async () => {
    const p = await popup();
    await click(p, button(p.r, "Atlas Cloud"));
    await click(p, byLabel(p.r, "Copier le mot de passe"));
    expect(p.timers.pending(CLIPBOARD_CLEAR_MS)).toBe(1);
    await click(p, byLabel(p.r, "Copier le nom d’utilisateur"));
    expect(p.timers.pending(CLIPBOARD_CLEAR_MS)).toBe(0);
    p.timers.fire(CLIPBOARD_CLEAR_MS);
    expect(p.writes.at(-1)).not.toBe("");
    expect(p.writes).toEqual(["pw-Secret-1", expect.any(String)]);
  });

  it("a second secret replaces the pending clear: one clear, of the last copy", async () => {
    const p = await popup();
    await click(p, button(p.r, "Atlas Cloud"));
    await click(p, byLabel(p.r, "Copier le mot de passe"));
    await click(p, byLabel(p.r, "Copier le code"));
    expect(p.timers.pending(CLIPBOARD_CLEAR_MS)).toBe(1);
    p.timers.fire(CLIPBOARD_CLEAR_MS);
    expect(p.writes).toEqual(["pw-Secret-1", "703083", ""]);
  });
});

describe("popup: the sign-in pill setting", () => {
  const store = (init: Record<string, unknown> = {}) => {
    const stored = new Map<string, unknown>(Object.entries(init));
    return {
      stored,
      storage: {
        get: async (k: string) => (stored.has(k) ? { [k]: structuredClone(stored.get(k)) } : {}),
        set: async (items: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(items)) stored.set(k, structuredClone(v));
        },
      },
    };
  };

  it("a switch, on by default; turning it off is kept in storage.local", async () => {
    const { stored, storage } = store();
    const r = root();
    const handle = mountPopup(r, { send: worker().send, timers: new ManualTimers(), storage });
    await handle.ready;
    await handle.settled();
    const box = r.querySelector<HTMLInputElement>("input[type=checkbox][aria-label='Pastille de connexion']")!;
    expect(box.checked).toBe(true);
    box.checked = false;
    box.dispatchEvent(new Event("change"));
    await handle.settled();
    expect(stored.get(AUTO_PILL_KEY)).toBe(false);
  });

  it("lists the never-list; a site's remove button takes it out", async () => {
    const { stored, storage } = store({ [AUTO_PILL_KEY]: false, [AUTO_PILL_NEVER_KEY]: ["linear.app", "atlas-cloud.test"] });
    const r = root();
    const handle = mountPopup(r, { send: worker().send, timers: new ManualTimers(), storage });
    await handle.ready;
    await handle.settled();
    expect(r.querySelector<HTMLInputElement>("input[aria-label='Pastille de connexion']")!.checked).toBe(false);
    expect(text(r)).toContain("Jamais sur ces sites");
    expect(text(r)).toContain("linear.app");
    r.querySelector<HTMLButtonElement>("button[aria-label='Retirer linear.app']")!.click();
    await handle.settled();
    expect(stored.get(AUTO_PILL_NEVER_KEY)).toEqual(["atlas-cloud.test"]);
    expect(text(r)).not.toContain("linear.app");
  });

  it("no never-list: no list shown", async () => {
    const { storage } = store();
    const r = root();
    const handle = mountPopup(r, { send: worker().send, timers: new ManualTimers(), storage });
    await handle.ready;
    await handle.settled();
    expect(text(r)).not.toContain("Jamais sur ces sites");
  });
});

describe("popup: the vault first in this profile", () => {
  const vaults = [
    { id: "v1", name: "Personnel" },
    { id: "v2", name: "Atlas" },
  ];
  const ranked = (list: unknown[], over: (m: UiToBg) => Reply | null = () => null) => {
    let preferred: string | null = null;
    return worker((m) => {
      const x = over(m);
      if (x) return x;
      if (m.type === "popup_profile_vaults") return { ok: { vaults: list, preferred } };
      if (m.type === "popup_prefer_vault") return { ok: { vaults: list, preferred: (preferred = m.vaultId) } };
      if (m.type === "popup_suggestions") return { ok: { domain: "atlas-cloud.test", items: preferred === "v2" ? [...items].reverse() : items } };
      return null;
    });
  };
  const control = (r: ParentNode) => r.querySelector<HTMLSelectElement>("select[aria-label='Coffre en premier dans ce profil']");
  const pick = (el: HTMLSelectElement, value: string) => {
    el.value = value;
    el.dispatchEvent(new Event("change"));
  };
  const rows = (r: ParentNode) => [...r.querySelectorAll("button.row")].map((x) => x.textContent ?? "");

  it("Auto or a vault: labelled, reachable by keyboard; a pick is sent and the list follows", async () => {
    const { r, w, handle } = setup(ranked(vaults));
    await handle.ready;
    await handle.settled();
    const el = control(r)!;
    expect([...el.options].map((o) => [o.value, o.textContent])).toEqual([["", "Auto"], ["v1", "Personnel"], ["v2", "Atlas"]]);
    expect(el.value).toBe("");
    // A native select, in the tab order, named by a visible label too.
    expect(el.tabIndex).toBe(0);
    expect(el.closest("label")!.textContent).toContain("Coffre en premier dans ce profil");
    const before = rows(r);
    pick(el, "v2");
    await handle.settled();
    expect(w.sent.filter((m) => m.type === "popup_prefer_vault")).toEqual([{ type: "popup_prefer_vault", vaultId: "v2" }]);
    expect(rows(r)).toEqual([...before].reverse());
    pick(control(r)!, "");
    await handle.settled();
    expect(w.sent.filter((m) => m.type === "popup_prefer_vault").at(-1)).toEqual({ type: "popup_prefer_vault", vaultId: null });
    expect(rows(r)).toEqual(before);
  });

  it("nothing to choose (one vault, an app that cannot rank, no answer): no control", async () => {
    for (const w of [ranked(vaults.slice(0, 1)), ranked([]), ranked(vaults, (m) => (m.type === "popup_profile_vaults" ? { err: "internal" } : null)), worker()]) {
      const { r, handle } = setup(w);
      await handle.ready;
      await handle.settled();
      expect(control(r)).toBeNull();
      expect(text(r)).not.toContain("Coffre en premier");
    }
  });

  it("vaults of several accounts carry their account's name", async () => {
    const { r, handle } = setup(ranked([{ ...vaults[0], account: "alex@atlas.dev" }, { ...vaults[0], id: "v3", account: "Soma Labs" }]));
    await handle.ready;
    await handle.settled();
    expect([...control(r)!.options].map((o) => o.textContent)).toEqual(["Auto", "Personnel, alex@atlas.dev", "Personnel, Soma Labs"]);
  });

  it("a refused pick goes back to what holds", async () => {
    const { r, handle } = setup(ranked(vaults, (m) => (m.type === "popup_prefer_vault" ? { err: "not_found" } : null)));
    await handle.ready;
    await handle.settled();
    const el = control(r)!;
    pick(el, "v2");
    await handle.settled();
    expect(el.value).toBe("");
  });
});
