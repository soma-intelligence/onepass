// The account a sign-in page says it is for (spec 2026-12-21, 3.4). Every address is fictional.
import { beforeEach, describe, expect, it } from "vitest";
import { findAccount, hashTypedUsername, withAccountHashes } from "../src/content/context";
import { analyzeDocument } from "../src/content/detect/forms";
import { RefRegistry } from "../src/content/detect/refs";
import { openShadowRoot, collectShadowRoots } from "../src/content/detect/shadow";
import { createFiller } from "../src/content/filler";
import { addressesIn, asAddress, urlAccount, urlDomain, visibleAccount } from "../src/content/shown-account";
import type { PageContext } from "../src/shared/messages";
import { byId, testGeometry } from "./detect/helpers";

const PRO = "alex.pro@example.com";
const PERSO = "alex.perso@example.com";
const URL_ = "https://accounts.example.test/signin/password";
const PASSWORD = '<input id="p" type="password" name="password" autocomplete="current-password"><button type="submit">Next</button>';

/** The account of `html` at `url`, as the content script finds it. */
function account(html: string, url = URL_, typed?: boolean): string | undefined {
  document.body.innerHTML = html;
  return again(url, typed).found;
}

function again(url = URL_, typed?: boolean) {
  const refs = new RefRegistry();
  const shadowRoots = collectShadowRoots(document, { shadowRootOf: openShadowRoot });
  const analysis = analyzeDocument(document, refs, { url, geometry: testGeometry, shadowRoots });
  const found = findAccount(document, analysis, refs, { url, geometry: testGeometry, ...(typed !== undefined ? { typed } : {}) });
  return { found, refs, analysis };
}

beforeEach(() => {
  document.head.innerHTML = "";
  document.body.innerHTML = "";
});

describe("findAccount: the sign-in pages people meet", () => {
  it("Google password step: the marker of the account chip", () => {
    expect(
      account(`<main><h1>Welcome</h1>
        <div role="button" id="profileIdentifier" data-email="${PRO}" data-identifier="${PRO}">${PRO}</div>
        <form><input type="hidden" name="identifierToken" value="abc">${PASSWORD}</form></main>`),
    ).toBe(PRO);
    // Its hidden identifier input alone is enough.
    expect(account(`<form>${PASSWORD}</form><input type="hidden" id="identifierId" value="${PRO}">`)).toBe(PRO);
  });

  it("Microsoft password step: the kept `loginfmt`, else the banner", () => {
    const page = (login: string, shown: string) => `
      <div class="banner"><div id="displayName" title="${shown}">${shown}</div></div>
      <form name="f1"><input type="text" name="loginfmt" id="i0116" aria-hidden="true" value="${login}">
        <input type="hidden" name="login" value="${login}">${PASSWORD}</form>`;
    expect(account(page(PRO, PRO))).toBe(PRO);
    expect(account(page("", PERSO))).toBe(PERSO);
    // A phone or a nickname in the banner is no address: nothing.
    expect(account(page("", "Alex M."))).toBeUndefined();
  });

  it("Okta like page: the identifier as text inside the form", () => {
    expect(
      account(`<main><form><h2>Verify with your password</h2>
        <div class="identifier-container"><span class="identifier" title="${PRO}">${PRO}</span></div>
        <label>Password ${PASSWORD}</label></form>
        <a href="/help">Unlock account?</a></main>`),
    ).toBe(PRO);
  });

  it("a page that says it beside the form, in a block around it", () => {
    expect(account(`<main><h1>Bienvenue</h1><p id="who">${PRO}</p><section><div><form>${PASSWORD}</form></div></section></main>`)).toBe(PRO);
    expect(account(`<p>Mot de passe de <b>${PRO}</b>.</p><form>${PASSWORD}</form>`)).toBe(PRO);
  });

  it("the URL's parameters, percent-encoded or with a bare plus", () => {
    const page = `<form>${PASSWORD}</form>`;
    for (const q of ["login_hint", "Email", "username", "email"]) expect(account(page, `${URL_}?${q}=${encodeURIComponent(PRO)}`)).toBe(PRO);
    expect(account(page, `${URL_}?email=alex+shop@example.com`)).toBe("alex+shop@example.com");
    // An account number, a name: not an address.
    expect(account(page, `${URL_}?login_hint=104857600&username=alex`)).toBeUndefined();
    expect(account(page, `${URL_}?email=${PRO}&login_hint=${PERSO}`)).toBeUndefined();
    // Also on the identifier step, whose field is still empty.
    expect(account('<form><input type="email" autocomplete="username"><button type="submit">Next</button></form>', `${URL_}?login_hint=${PRO}`)).toBe(PRO);
  });

  it("the order: typed, kept by the form, marked, in the URL, shown", () => {
    const url = `${URL_}?email=url@example.com`;
    const text = "<p>text@example.com</p>";
    const marker = '<div data-email="marker@example.com">M</div>';
    const kept = '<input type="email" name="email" value="kept@example.com" readonly>';
    expect(account(`${text}<form>${PASSWORD}</form>`)).toBe("text@example.com");
    expect(account(`${text}<form>${PASSWORD}</form>`, url)).toBe("url@example.com");
    expect(account(`${text}${marker}<form>${PASSWORD}</form>`, url)).toBe("marker@example.com");
    expect(account(`${text}${marker}<form>${kept}${PASSWORD}</form>`, url)).toBe("kept@example.com");
    expect(account(`${text}${marker}<form>${kept}<input type="email" autocomplete="username" value="typed@example.com">${PASSWORD}</form>`, url)).toBe("typed@example.com");
  });
});

describe("findAccount: when the page does not say", () => {
  it("two different addresses give no hint, the same one twice does", () => {
    expect(account(`<p>${PRO}</p><p>${PERSO}</p><form>${PASSWORD}</form>`)).toBeUndefined();
    expect(account(`<p>${PRO}</p><form><p>${PERSO}</p>${PASSWORD}</form>`)).toBeUndefined();
    expect(account(`<p>${PRO}</p><p>Alex.Pro@Example.com</p><form>${PASSWORD}</form>`)).toBe(PRO);
    // At any step: an undecided marker is not settled by the text under it.
    expect(account(`<div data-email="${PRO}">a</div><div data-email="${PERSO}">b</div><form><p>${PRO}</p>${PASSWORD}</form>`)).toBeUndefined();
  });

  it("an address in a footer, a mail link or a service mailbox is not the account", () => {
    expect(account(`<form>${PASSWORD}</form><footer>support@example.com</footer>`)).toBeUndefined();
    expect(account(`<form>${PASSWORD}</form><div role="contentinfo"><p>alex.legal@example.com</p></div>`)).toBeUndefined();
    expect(account(`<form>${PASSWORD}</form><p>Trouble? <a href="mailto:alex.desk@example.com">alex.desk@example.com</a></p>`)).toBeUndefined();
    expect(account(`<form>${PASSWORD}<p>Need help? support@example.com</p></form>`)).toBeUndefined();
    // They do not hide the account either.
    expect(account(`<p>${PRO}</p><form>${PASSWORD}<p>support@example.com</p></form><footer>help@example.com</footer>`)).toBe(PRO);
  });

  it("an address far from the field is not the account", () => {
    const at = (rect: string) => {
      document.body.innerHTML = `<p data-test-rect="${rect}">${PRO}</p><form data-test-rect="400,300,320,200"><input id="p" data-test-rect="400,400,320,40" type="password" autocomplete="current-password"></form>`;
      return visibleAccount(byId("p"), document.querySelector("form")!, testGeometry);
    };
    expect(at("400,200,320,20")).toBe(PRO); // above
    expect(at("60,380,240,20")).toBe(PRO); // beside
    expect(at("400,900,320,20")).toBeUndefined(); // the legal line of a tall page
    expect(at("400,600,320,20")).toBeUndefined(); // help under the form
    expect(at("400,2,320,8")).toBe(PRO);
    expect(at("1300,400,200,20")).toBeUndefined(); // another column
  });

  it("an address inside a hidden element is not shown", () => {
    for (const attr of ["hidden", 'style="display:none"', 'style="visibility:hidden"', 'aria-hidden="true"', 'data-test-rect="0,0,1,1"']) {
      const hide = attr === "hidden" ? 'style="display:none" hidden' : attr;
      expect(account(`<div ${hide}><p ${hide}>${PRO}</p></div><form>${PASSWORD}</form>`), attr).toBeUndefined();
      expect(account(`<div ${hide}><p ${hide} data-email="${PRO}">x</p></div><form>${PASSWORD}</form>`), attr).toBeUndefined();
    }
    expect(account(`<template><p>${PRO}</p></template><script type="text/plain">${PRO}</script><form>${PASSWORD}</form>`)).toBeUndefined();
  });

  it("a page that still asks for the identifier, or has no password, reads no text", () => {
    expect(account(`<p>Demo: demo@example.com</p><form><input name="username" autocomplete="username">${PASSWORD}</form>`)).toBeUndefined();
    expect(account(`<p>${PRO}</p><form><input type="email" autocomplete="username"><button type="submit">Next</button></form>`)).toBeUndefined();
    expect(account(`<p>${PRO}</p>`)).toBeUndefined();
  });

  it("without a gesture, what was typed is not used and hides what the page says", () => {
    const typed = `<p>${PRO}</p><form><input name="username" autocomplete="username" value="${PERSO}">${PASSWORD}</form>`;
    expect(account(typed, URL_, true)).toBe(PERSO);
    expect(account(typed, URL_, false)).toBeUndefined();
    expect(account(`<p>${PRO}</p><form>${PASSWORD}</form>`, URL_, false)).toBe(PRO);
  });

  it("an identifier Cléon wrote itself is no word of the page", () => {
    document.body.innerHTML = `<form><input id="u" name="username" autocomplete="username">${PASSWORD}</form>`;
    const first = again();
    const fill = createFiller({ refs: first.refs, analyze: () => first.analysis, resolve: (ref, a) => a.forms.find((f) => f.ref === ref) ?? null, geometry: testGeometry });
    expect(fill.fill(first.analysis.forms[0]!.ref, { username: PRO }).filled).toContain("username");
    (byId("u") as HTMLInputElement).readOnly = true;
    expect(again().found).toBeUndefined();
  });
});

describe("findAccount: hostile and unusual text", () => {
  it("right-to-left text, bidi marks and zero-width characters around the address", () => {
    expect(account(`<p dir="rtl">\u200Fكلمة المرور للحساب \u202A${PRO}\u202C\u200F</p><form>${PASSWORD}</form>`)).toBe(PRO);
    expect(account(`<p dir="rtl">חשבון:\u2066${PRO}\u2069</p><form>${PASSWORD}</form>`)).toBe(PRO);
    expect(account(`<p>alex.pro\u200B@\u00ADexample.com</p><form>${PASSWORD}</form>`)).toBe(PRO);
    expect(account(`<p>${PRO}さんのパスワード</p><form>${PASSWORD}</form>`)).toBe(PRO);
  });

  it("an address broken by <wbr> is read whole", () => {
    expect(account(`<p>alex.pro<wbr>@example<wbr>.com</p><form>${PASSWORD}</form>`)).toBe(PRO);
  });

  it("a masked or cut address is refused, not read as a shorter one", () => {
    for (const masked of ["a***z@example.com", "a•••z@example.com", "a…z@example.com", "alex@exam…"]) {
      expect(account(`<p>${masked}</p><form>${PASSWORD}</form>`), masked).toBeUndefined();
    }
  });

  it("very long text costs little, and what is past the bound is not read", () => {
    const t0 = performance.now();
    expect(account(`<p>${"a".repeat(200_000)}@example.com</p><form>${PASSWORD}</form>`)).toBeUndefined();
    expect(account(`<p>${"a@".repeat(100_000)}</p><form>${PASSWORD}</form>`)).toBeUndefined();
    expect(account(`<p>${"word ".repeat(40_000)}${PRO}</p><form>${PASSWORD}</form>`)).toBeUndefined();
    expect(account(`<p>${PRO} ${"word ".repeat(40_000)}</p><form>${PASSWORD}</form>`)).toBe(PRO);
    expect(performance.now() - t0).toBeLessThan(2_000);
    // Cut at the bound: half an address is none.
    expect(addressesIn(`${"x ".repeat(990)}${"a".repeat(8)}@example.com.evil.test`)).toEqual([]);
  });

  it("a form in a web component: the text of its shadow root, then around its host", () => {
    document.body.innerHTML = "<x-login></x-login>";
    const root = document.querySelector("x-login")!.attachShadow({ mode: "open" });
    root.innerHTML = `<p id="who">${PRO}</p><div><form>${PASSWORD}</form></div>`;
    expect(again().found).toBe(PRO);
    root.getElementById("who")!.remove();
    expect(again().found).toBeUndefined();
    document.body.insertAdjacentHTML("afterbegin", `<p>${PERSO}</p>`);
    expect(again().found).toBe(PERSO);
  });
});

describe("addresses and domains", () => {
  it("asAddress takes one whole address only", () => {
    expect(asAddress("  Alex.Pro+x@mail.example.co.uk ")).toBe("Alex.Pro+x@mail.example.co.uk");
    expect(asAddress("élodie@exemple.fr")).toBe("élodie@exemple.fr");
    for (const bad of ["", "alex", "@example.com", "alex@", "alex@localhost", "alex@example.c", "alex@-x.com", "alex@example..com", "a b@example.com", "a@b@example.com", `${"a".repeat(65)}@example.com`, "alex@10.0.0.1"]) {
      expect(asAddress(bad), bad).toBeUndefined();
    }
  });

  it("addressesIn drops the punctuation of the sentence around", () => {
    expect(addressesIn(`Connecté : « ${PRO} ». Ou (${PERSO}), "${PRO}"!`)).toEqual([PRO, PERSO, PRO]);
    expect(addressesIn(`mailto:${PRO}?subject=x`)).toEqual([PRO]);
    expect(addressesIn(`le mot de passe d'${PRO}`)).toEqual([PRO]);
  });

  it("urlDomain: `hd` or `domain_hint`, one real domain", () => {
    expect(urlDomain(`${URL_}?hd=Example.com`)).toBe("example.com");
    expect(urlDomain(`${URL_}?domain_hint=%40atlas.example`)).toBe("atlas.example");
    for (const q of ["", "hd=*", "domain_hint=organizations", "hd=a.com&domain_hint=b.com", "hd=%20", "hd=a b.com"]) expect(urlDomain(`${URL_}?${q}`), q).toBeUndefined();
    expect(urlDomain("not a url")).toBeUndefined();
    expect(urlAccount("not a url")).toBeUndefined();
  });
});

describe("withAccountHashes", () => {
  const SALT = "00".repeat(32);
  const ctx: PageContext = { origin: "https://a.test", top_origin: "https://a.test", frame_kind: "top", forms: [], typed_username_hash: null };
  const hex = (b: number[]) => b.map((x) => x.toString(16).padStart(2, "0")).join("");

  it("the account and the domain leave as salted hashes, never as text", async () => {
    const out = await withAccountHashes(ctx, SALT, { chosen: PRO }, `${URL_}?hd=Example.com`);
    expect(hex(out.typed_username_hash!)).toBe(await hashTypedUsername(SALT, PRO));
    expect("shown_username_hash" in out).toBe(false);
    expect(out.account_domain_hash).toBe(await hashTypedUsername(SALT, "example.com"));
    expect(JSON.stringify(out)).not.toMatch(/alex|example/i);
    // Another session, another hash.
    expect((await withAccountHashes(ctx, "11".repeat(32), { chosen: PRO }, URL_)).typed_username_hash).not.toEqual(out.typed_username_hash);
  });

  it("an account nobody clicked for goes in the field that only orders", async () => {
    const out = await withAccountHashes(ctx, SALT, { shown: PRO }, URL_);
    expect(out).toEqual({ ...ctx, shown_username_hash: await hashTypedUsername(SALT, PRO) });
    expect(out.typed_username_hash).toBeNull();
  });

  it("no domain announced: the field is not there at all; no account: null", async () => {
    for (const none of [{ chosen: undefined }, { shown: undefined }]) {
      const out = await withAccountHashes(ctx, SALT, none, URL_);
      expect(out).toEqual(ctx);
      expect("account_domain_hash" in out || "shown_username_hash" in out).toBe(false);
    }
  });
});
