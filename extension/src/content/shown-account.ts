// The account a sign-in page says it is for (spec 2026-12-21, 3.4): the identifier the site kept
// in a hidden or read-only field, a known marker, a URL parameter, or the one address shown next
// to the password field. Pure functions over the document; `context.ts` puts them in order after
// what the user typed.
//
// What is found here only orders the logins of this very origin (a page that lies steers its own
// logins, nothing else) and leaves the content script as a salted hash only. Never logged, never
// kept, never sent as text.
//
// Every step answers `undefined` (nothing found, the next step looks), `null` (several addresses:
// the page does not say which, no hint at all) or the one address.
import { autocompleteRole } from "./detect/fields";
import { composedClosest, composedParent } from "./detect/shadow";
import { domGeometry, type Geometry, isRendered, isVisible } from "./detect/visibility";
import { filledByUs, nativeValue } from "./filler";

/** `undefined`: nothing; `null`: several different ones. */
export type Shown = string | null | undefined;

/** Longest address (RFC 5321) and longest domain name. */
export const MAX_ADDRESS = 254;
const MAX_DOMAIN = 253;
/** Longest non-address identifier read from a hidden field. */
const MAX_IDENTIFIER = 128;
/** Characters of one text node read, and text nodes walked (hostile or endless pages). */
const MAX_TEXT = 2000;
const MAX_TEXT_NODES = 3000;
const MAX_INPUTS = 200;
const MAX_MARKERS = 20;
/** Ancestors of the form whose text is still "near" it (Google's own page needs five). */
const MAX_CLIMB = 6;
/**
 * How far from the password field an address outside its form may be shown, in CSS px. A page
 * names the account above or beside the field; what is under it is help and legal text.
 */
export const NEAR_ABOVE_PX = 400;
export const NEAR_BESIDE_PX = 480;
export const NEAR_BELOW_PX = 120;

/** Marks with no glyph a page may put around or inside an address: bidi controls, joiners, soft hyphen. */
const INVISIBLE = /[\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;
/**
 * What an address is cut at: anything but Latin, Greek or Cyrillic letters, digits and the signs
 * of an address. The mask signs stay in (`a•••z@example.com`), so a masked address is refused
 * whole instead of read as `z@example.com`.
 */
const CUT = /[^\p{Script=Latin}\p{Script=Greek}\p{Script=Cyrillic}\p{M}\p{N}@._%+\-*•●∙·…]+/u;
const LOCAL = /^[\p{L}\p{M}\p{N}._%+-]{1,64}$/u;
const LABEL = /^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{M}\p{N}])?$/u;
const TOP_LABEL = /^(?:\p{L}[\p{L}\p{M}]{1,62}|xn--[a-z0-9-]{1,59})$/iu;
/** Mailboxes of the site itself, not of the person signing in; read as text only. */
const SITE_MAILBOX = /^(?:support|help|helpdesk|contact|info|no-?reply|privacy|security|abuse|postmaster|webmaster)@/i;

/** Text that is never the account shown: page furniture, mail links, code, other controls. */
const NOT_ACCOUNT =
  'footer, nav, aside, [role="contentinfo" i], [role="navigation" i], [role="complementary" i], a[href^="mailto:" i], ' +
  "script, style, noscript, template, select, option, textarea, [contenteditable]:not([contenteditable=false i])";

function isDomain(s: string): boolean {
  if (s.length > MAX_DOMAIN) return false;
  const labels = s.split(".");
  return labels.length >= 2 && labels.every((l) => LABEL.test(l)) && TOP_LABEL.test(labels[labels.length - 1] ?? "");
}

/** `raw` as an address (invisible marks and outer blanks dropped), or undefined. */
export function asAddress(raw: string): string | undefined {
  if (raw.length > MAX_TEXT) return undefined;
  const s = raw.replace(INVISIBLE, "").trim();
  if (s.length > MAX_ADDRESS) return undefined;
  const at = s.lastIndexOf("@");
  if (at < 1 || !LOCAL.test(s.slice(0, at)) || !isDomain(s.slice(at + 1))) return undefined;
  return s;
}

/** The addresses written in `text` (its first characters), in order, duplicates included. */
export function addressesIn(text: string): string[] {
  const out: string[] = [];
  const tokens = text.slice(0, MAX_TEXT).replace(INVISIBLE, "").split(CUT);
  // The last word of a long text may be cut in two.
  if (text.length > MAX_TEXT) tokens.pop();
  for (const token of tokens) {
    if (!token.includes("@")) continue;
    const a = asAddress(token.replace(/^[.-]+/, "").replace(/[._%+-]+$/, ""));
    if (a !== undefined) out.push(a);
  }
  return out;
}

/** The one value of `found`, whatever its case. */
function only(found: readonly string[]): Shown {
  const first = found[0];
  if (first === undefined) return undefined;
  const key = first.toLowerCase();
  return found.every((x) => x.toLowerCase() === key) ? first : null;
}

const IDENTIFIER_NAME = /^(?:user(?:[_-]?(?:name|id|email|login))?|login(?:[_-]?(?:fmt|id|name|email))?|e-?mail(?:[_-]?address)?|identifier|account(?:[_-]?(?:name|id|email))?)$/i;

/** The inputs of the form (those tied to it from outside included), or of a container without one. */
function inputsOf(container: Element): HTMLInputElement[] {
  const all = container instanceof HTMLFormElement ? Array.from(container.elements) : Array.from(container.querySelectorAll("input"));
  return all.filter((e): e is HTMLInputElement => e instanceof HTMLInputElement).slice(0, MAX_INPUTS);
}

/**
 * The identifier the site carries in the password's own form, in a field the user does not fill:
 * `type=hidden`, not shown, read-only or disabled. An address in a field named like an identifier;
 * without any, whatever a field marked `autocomplete="username"` holds.
 */
export function keptIdentifier(container: Element, geometry: Geometry = domGeometry): Shown {
  const addresses: string[] = [];
  const names: string[] = [];
  for (const el of inputsOf(container)) {
    if (el.type === "password") continue;
    const role = autocompleteRole(el);
    const marked = role === "username" || role === "email";
    if (!marked && !IDENTIFIER_NAME.test(el.name) && !IDENTIFIER_NAME.test(el.id)) continue;
    if (el.type === "checkbox" || el.type === "radio" || isVisible(el, geometry) || filledByUs(el)) continue;
    const value = nativeValue(el).trim();
    const a = asAddress(value);
    if (a !== undefined) addresses.push(a);
    else if (role === "username" && value !== "" && value.length <= MAX_IDENTIFIER) names.push(value);
  }
  return only(addresses.length > 0 ? addresses : names);
}

/** Where the big sign-in pages name the account: Google's attributes and ids, Microsoft's banner. */
const MARKERS = "[data-email], [data-identifier], #profileIdentifier, #displayName, #identifierId";

/** The address of the known markers shown in `roots` (an input's value counts even hidden). */
export function markedAccount(roots: readonly ParentNode[], geometry: Geometry = domGeometry): Shown {
  const found: string[] = [];
  for (const root of roots) {
    for (const el of Array.from(root.querySelectorAll(MARKERS)).slice(0, MAX_MARKERS)) {
      if (el instanceof HTMLInputElement) {
        const a = filledByUs(el) ? undefined : asAddress(nativeValue(el));
        if (a !== undefined) found.push(a);
        continue;
      }
      if (!isRendered(el, geometry)) continue;
      const attrs = ["data-email", "data-identifier"].flatMap((n) => asAddress(el.getAttribute(n) ?? "") ?? []);
      found.push(...(attrs.length > 0 ? attrs : addressesIn(el.textContent ?? "")));
    }
  }
  return only(found);
}

const ACCOUNT_PARAMS: ReadonlySet<string> = new Set(["login_hint", "email", "username"]);
const DOMAIN_PARAMS: ReadonlySet<string> = new Set(["hd", "domain_hint"]);

/** Values of the query parameters named in `names` (whatever their case), or none for a bad URL. */
function params(url: string, names: ReadonlySet<string>): string[] {
  let q: URLSearchParams;
  try {
    q = new URL(url).searchParams;
  } catch {
    return [];
  }
  return [...q].filter(([k]) => names.has(k.toLowerCase())).map(([, v]) => v);
}

/** The address the page's URL carries (`login_hint`, `Email`, `username`, `email`). */
export function urlAccount(url: string): Shown {
  // A "+" left unescaped in a query reads as a blank, which no address has.
  return only(params(url, ACCOUNT_PARAMS).flatMap((v) => asAddress(v.trim().replace(/ /g, "+")) ?? []));
}

/**
 * The email domain the page's URL announces (`hd` of Google, `domain_hint` of Microsoft), without
 * a leading "@". Undefined for a wildcard, a word (`organizations`) or several domains.
 */
export function urlDomain(url: string): string | undefined {
  const found = params(url, DOMAIN_PARAMS)
    .map((v) => v.trim().replace(/^@/, "").toLowerCase())
    .filter(isDomain);
  return only(found) ?? undefined;
}

/** The text of `n` with the pieces a `<wbr>` cut off it. */
function unbroken(n: Text): string {
  let out = n.data;
  const join = (step: "previousSibling" | "nextSibling", add: (s: string) => void) => {
    let len = 0;
    for (let s = n[step]; s !== null && len < MAX_ADDRESS; s = s[step]) {
      if (s instanceof Text) {
        add(s.data);
        len += s.data.length;
      } else if (!(s instanceof Element) || s.localName !== "wbr") break;
    }
  };
  if (out.length > MAX_TEXT) return out;
  join("previousSibling", (s) => (out = s.slice(-MAX_ADDRESS) + out));
  join("nextSibling", (s) => (out += s.slice(0, MAX_ADDRESS)));
  return out;
}

/** `el` is shown above, beside or just under `field`. */
function near(el: Element, field: Element, geometry: Geometry): boolean {
  const a = geometry(el).rect;
  const f = geometry(field).rect;
  const aside = Math.max(a.left - (f.left + f.width), f.left - (a.left + a.width));
  return f.top - (a.top + a.height) <= NEAR_ABOVE_PX && a.top - (f.top + f.height) <= NEAR_BELOW_PX && aside <= NEAR_BESIDE_PX;
}

/**
 * The one address a person reads next to the password field: in its form, or near it in one of the
 * closest blocks around that form. Page furniture, mail links and the site's own mailboxes do not
 * count, nor does anything not rendered.
 */
export function visibleAccount(password: Element, container: Element, geometry: Geometry = domGeometry): Shown {
  const doc = password.ownerDocument;
  // A tree walker stays in its own tree: every shadow root left on the way up is a tree of its own.
  const trees: Node[] = [];
  let area = container;
  for (let i = 0; i < MAX_CLIMB; i++) {
    const up = composedParent(area);
    if (up === null || up === doc.documentElement) break;
    if (area.parentElement === null) trees.push(area.getRootNode());
    area = up;
  }
  trees.push(area);
  const found: string[] = [];
  let left = MAX_TEXT_NODES;
  for (const tree of trees) {
    const walker = doc.createTreeWalker(tree, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode() as Text | null; n !== null && left > 0; n = walker.nextNode() as Text | null, left--) {
      if (!n.data.includes("@")) continue;
      const el = n.parentElement;
      if (!el || composedClosest(el, NOT_ACCOUNT) !== null) continue;
      const here = addressesIn(unbroken(n)).filter((a) => !SITE_MAILBOX.test(a));
      if (here.length === 0 || !isRendered(el, geometry)) continue;
      if (!container.contains(el) && !near(el, password, geometry)) continue;
      found.push(...here);
    }
  }
  return only(found);
}
