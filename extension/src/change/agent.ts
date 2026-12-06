// "Changer pour moi" (spec 2026-12-04, part B): the page side of the agent that changes a site's
// password. One copy runs in each frame of the page (WKWebView user script, or Playwright init
// script in the lab). It reads the frame, says what it shows, and fills or submits on request.
// It never decides on its own: the driver (Swift in Cleon, `driver.ts` in the lab) does.
//
// Hard rule: a CAPTCHA is reported, never touched. Nothing here clicks, focuses or reads inside
// a CAPTCHA widget, and `submit` refuses while one is asking.

import type { FieldRole, FormInfo, PageAnalysis } from "../shared/messages";
import { detectCaptcha } from "../content/detect/captcha";
import { analyzeDocument } from "../content/detect/forms";
import { RefRegistry } from "../content/detect/refs";
import { pageText } from "../content/detect/text";

/** What the frame shows, most urgent first. */
export type PageState =
  | "captcha"
  | "email_wait"
  | "success"
  | "error"
  | "otp"
  | "change"
  | "login"
  | "unknown";

export interface Detected {
  state: PageState;
  /** The error text near the fields (state `error`), lowercased, at most 200 characters. */
  error?: string;
}

// Page wording, normalized like `pageText` (lowercase, no accents). fr, en, es, it, de.
const SUCCESS_TEXT =
  /\b(password (has been |was )?(changed|updated|reset)|new password (is )?(saved|active)|mot de passe (a ete |a bien ete )?(modifie|change|mis a jour)|contrasena (ha sido |fue )?(cambiada|actualizada)|password (e stata |aggiornata|modificata)|passwort (wurde )?(geandert|aktualisiert))/;
const EMAIL_TEXT =
  /\b(check your (e-?mail|inbox)|we (have )?sent (you )?an? (e-?mail|link)|confirm(ation)? (link|e-?mail)|verifie (ta|votre) (boite|messagerie|e-?mail)|e-?mail de confirmation|lien de confirmation|revisa tu correo|correo de confirmacion|controlla (la tua )?(e-?mail|posta)|e-?mail di conferma|bestatigungs-?(e-?mail|link)|prufe dein(en)? (posteingang|e-?mail))/;
const ERROR_TEXT =
  /\b(error|invalid|incorrect|wrong|must (contain|be|have|include)|too (short|long)|does ?n.?t match|not match|erreur|invalide|incorrect|doit (contenir|comporter|faire)|trop (court|long)|ne correspond(ent)? pas|debe (contener|tener)|no coincide|deve (contenere|avere)|non corrisponde|muss .{0,20}enthalten|stimmt nicht|ungultig|use \d+ to \d+ characters|entre \d+ et \d+ caracteres)/;

/** Elements whose text is an error message: alerts and the usual error classes. */
const ERROR_SELECTOR =
  '[role="alert"], [aria-live="assertive"], .error, .errors, .alert-danger, .invalid-feedback, .field-error, [class*="error" i]';

const refs = new RefRegistry();
let last: PageAnalysis | null = null;

function analyze(doc: Document): PageAnalysis {
  last = analyzeDocument(doc, refs);
  return last;
}

function visibleText(el: Element): string {
  const box = el.getBoundingClientRect();
  if (box.width === 0 && box.height === 0) return "";
  return (el.textContent ?? "")
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 200);
}

/** An error message shown in the frame (light DOM or open shadow roots), or null. */
function errorText(doc: Document): string | null {
  const roots: (Document | ShadowRoot)[] = [doc];
  for (const el of Array.from(doc.querySelectorAll("*"))) {
    if (el.shadowRoot) roots.push(el.shadowRoot);
  }
  for (const root of roots) {
    for (const el of Array.from(root.querySelectorAll(ERROR_SELECTOR)).slice(0, 50)) {
      const text = visibleText(el);
      if (text !== "" && ERROR_TEXT.test(text)) return text;
    }
  }
  return null;
}

function hasRole(form: FormInfo, role: FieldRole): boolean {
  return form.fields.some((f) => f.role === role);
}

function changeForm(a: PageAnalysis): FormInfo | undefined {
  return a.forms.find((f) => f.kind === "change_password" || (f.kind === "signup" && hasRole(f, "new_password")));
}

function loginForm(a: PageAnalysis): FormInfo | undefined {
  return a.forms.find((f) => f.kind === "login" && f.fields.some((x) => x.role === "current_password"));
}

function otpForm(a: PageAnalysis): FormInfo | undefined {
  return a.forms.find((f) => f.kind === "otp");
}

export function detect(doc: Document = document): Detected {
  if (detectCaptcha(doc) === "challenge") return { state: "captcha" };
  const a = analyze(doc);
  const text = pageText(doc);
  const err = errorText(doc);
  const formShown = changeForm(a) !== undefined || loginForm(a) !== undefined || otpForm(a) !== undefined;
  if (!formShown && EMAIL_TEXT.test(text)) return { state: "email_wait" };
  if (!formShown && SUCCESS_TEXT.test(text)) return { state: "success" };
  if (err !== null) return { state: "error", error: err };
  if (otpForm(a)) return { state: "otp" };
  if (changeForm(a)) return { state: "change" };
  if (loginForm(a)) return { state: "login" };
  return { state: "unknown" };
}

/** Sets a value the way typing does, so page frameworks see it. */
function setValue(el: Element, value: string): void {
  if (!(el instanceof HTMLInputElement)) return;
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  el.focus();
  if (setter) setter.call(el, value);
  else el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
}

function fill(form: FormInfo, values: Partial<Record<FieldRole, string>>): number {
  let n = 0;
  for (const field of form.fields) {
    const value = values[field.role];
    if (value === undefined) continue;
    const el = refs.get(field.ref);
    if (el === null) continue;
    setValue(el, value);
    n += 1;
  }
  return n;
}

let pending: FormInfo | undefined;

/** The sign-in form (or the "current password" step): username if asked, password. */
export function fillLogin(username: string, password: string): boolean {
  const form = loginForm(last ?? analyze(document));
  if (!form) return false;
  pending = form;
  return fill(form, { username, email: username, current_password: password }) > 0;
}

/** The change form: current password when asked, new password, confirmation. */
export function fillChange(current: string, next: string): boolean {
  const form = changeForm(last ?? analyze(document));
  if (!form) return false;
  pending = form;
  return fill(form, { current_password: current, new_password: next, confirm_password: next }) > 0;
}

/** The one-time code step (single field or split cells). */
export function fillOtp(code: string): boolean {
  const form = otpForm(last ?? analyze(document));
  if (!form) return false;
  pending = form;
  let n = 0;
  for (const field of form.fields) {
    if (field.role !== "otp") continue;
    if (field.parts && field.parts.length > 1) {
      field.parts.forEach((ref, i) => {
        const el = refs.get(ref);
        if (el) setValue(el, code[i] ?? "");
      });
      n += 1;
    } else {
      const el = refs.get(field.ref);
      if (el) {
        setValue(el, code);
        n += 1;
      }
    }
  }
  return n > 0;
}

const SUBMIT_TEXT =
  /\b(save|submit|update|change|confirm|continue|next|ok|enregistrer|valider|changer|modifier|confirmer|continuer|suivant|guardar|cambiar|continuar|siguiente|salva|cambia|conferma|continua|avanti|speichern|andern|bestatigen|weiter)\b/;

/** A form with no submit button of its own (no `<form>`, a shadow root): the button next to its fields. */
function nearestButton(form: FormInfo): HTMLElement | null {
  const field = form.fields.map((f) => refs.get(f.ref)).find((x): x is Element => x !== null);
  if (!field) return null;
  const scope: ParentNode = field.closest("form") ?? (field.getRootNode() as Document | ShadowRoot);
  const buttons = Array.from(
    scope.querySelectorAll<HTMLElement>('button, input[type="submit"], input[type="button"], [role="button"]'),
  ).filter((b) => {
    const box = b.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && !(b as HTMLButtonElement).disabled;
  });
  const label = (b: HTMLElement) =>
    [b.textContent, b.getAttribute("aria-label"), (b as HTMLInputElement).value]
      .join(" ")
      .normalize("NFD")
      .replace(/\p{M}/gu, "")
      .toLowerCase();
  return buttons.find((b) => SUBMIT_TEXT.test(label(b))) ?? (buttons.length === 1 ? (buttons[0] ?? null) : null);
}

/** Sends the form last filled: its submit button, else the form itself. Refused under a CAPTCHA. */
export function submit(): boolean {
  if (detectCaptcha(document) === "challenge") return false;
  const form = pending;
  if (!form) return false;
  const button = form.submitRef ? refs.get(form.submitRef) : null;
  if (button instanceof HTMLElement) {
    button.click();
    return true;
  }
  const near = nearestButton(form);
  if (near) {
    near.click();
    return true;
  }
  const el = refs.get(form.ref);
  if (el instanceof HTMLFormElement) {
    el.requestSubmit();
    return true;
  }
  const field = form.fields.map((f) => refs.get(f.ref)).find((x) => x instanceof HTMLInputElement);
  if (field instanceof HTMLInputElement) {
    field.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, composed: true }));
    field.form?.requestSubmit();
    return true;
  }
  return false;
}

/** The global the driver calls (`window.__cleonChange`). */
export const api = { detect: () => detect(document), fillLogin, fillChange, fillOtp, submit };

declare global {
  interface Window {
    __cleonChange?: typeof api;
  }
}

if (typeof window !== "undefined" && window.__cleonChange === undefined) {
  Object.defineProperty(window, "__cleonChange", { value: Object.freeze(api), configurable: false });
}
