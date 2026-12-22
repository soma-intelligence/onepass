// The one-click sign-in chain (spec 8.6, 8.7) as a pure state machine: no
// browser API, the clock is a parameter. The driver (driver.ts) feeds it the
// analyses of the chain's tab (origin from `sender`): the top frame's, or
// those of a child frame of exactly the top frame's origin that holds the
// sign-in form (spec C1); the navigations and load completions of the top
// frame and of the frame the last step acted in; and timer ticks. It runs
// the actions the machine returns, in the frame of the analysis.
//
// The state is plain JSON, persisted in `storage.session` by the driver. It
// holds ids, labels, hosts and times, never a secret: values are fetched
// from the host just in time by the driver for each action.
//
// Double submission: every acted step records a signature of the page (kind
// of step, host and path, fields involved) and the navigation counter of the
// page (top frame, or the frame the chain acts in). The same signature on the same navigation is a re-analysis of a
// page already handled (ignored); on a later navigation it is the same step
// coming back (password refused): `repeat`.
//
// Smart fill (spec 5.3): a chain started by a fill plan carries the plan's
// roles and intent (`planned`), reported by `note_fill` at `done`. A page the
// chain does not recognize is planned again once (`replan` action, then
// `planStep` with the plan's login group of the chain's item) before the
// chain gives up with `unknown`.
import { t } from "../../shared/i18n";
import type { FillField, Summary } from "../../bridge/client";
import { parseOrigin } from "../../shared/domain";
import type { FieldRole, FillIntent, FillStep, FormInfo, PageAnalysis, ProviderId } from "../../shared/messages";
import { PROVIDERS } from "../../shared/providers";
import { type ChainPhase, type ChainStepView, type ChainView, STOP_REASONS, type StepState, type StepWhat, type StopReason } from "../../shared/ui";
import { titleFromSite } from "../save";

/** Spec 8.6: the whole chain must finish within 60 s of the click. */
export const DEADLINE_MS = 60_000;
/** Spec 8.6: no recognized field 4 s after the page finished loading. */
export const UNKNOWN_MS = 4_000;
/**
 * Back on the site without a sign-in form for this long: done. Never sooner
 * than `UNKNOWN_MS` after the page loaded (spec B1: its form may come late).
 */
export const DONE_SETTLE_MS = 1_500;
/** A submitted form still there, same document, after this long: refused. */
export const REPEAT_MS = 8_000;
/**
 * After a step that sent the identifier alone, how long the next page may take to build its
 * password form (counted from its load) before the chain calls the sign-in done. The same wait
 * for the code form after the password of a login that holds a one-time code.
 */
export const PASSWORD_WAIT_MS = 10_000;

export type ChainStatus = ChainView["status"];

export type StepKind = "fill" | "otp" | "provider_click" | "account" | "done" | "stop";

export interface ChainStep {
  kind: StepKind;
  /** Page signature the step acted on ("" for done / stop). */
  sig: string;
  /** Navigation counter of the page when the step ran. */
  nav: number;
  /** Child frame the step acted in (spec C1); absent for the top frame. */
  frameId?: number;
  /** Exact origin of the site page the step acted on; absent on the provider. */
  origin?: string;
  at: number;
  /** Set when the step submitted its form. */
  submittedAt?: number;
  /** The submit did not reach the form (re-rendered): retried once on its copy. */
  missed?: boolean;
  /** A fill of the site's identifier without its password (the password step is still to come). */
  identifier?: true;
  /** The retry on the copy was sent: a second miss is not retried. */
  retried?: boolean;
  label: string;
  detail?: string;
  state: StepState;
}

export interface ChainPage {
  /** Navigations of the top frame, or of the frame the chain acts in, since the start. */
  nav: number;
  /** Load completed (`webNavigation.onCompleted`) at. */
  settledAt?: number;
  /** Latest analysis (the content script reports only changes) at. */
  seenAt?: number;
  /** The latest analysis showed nothing the chain can act on. */
  idle: boolean;
  /** Signature of the latest recognized analysis. */
  sig?: string;
  /** Back on the site without a form since; done after `DONE_SETTLE_MS`. */
  doneAt?: number;
  /** This page was planned again (`replan`) after it went unknown: next time, `unknown`. */
  replanned?: boolean;
  /** The latest analysis showed a CAPTCHA widget that asked nothing: a refused submit here is a CAPTCHA, not a wrong password. */
  widget?: boolean;
  /**
   * Back on the site, the page carries a sign-out control (`PageAnalysis.signedIn`): the session
   * is open, no later form (password, code) is waited for. Done after `DONE_SETTLE_MS`.
   */
  signedIn?: true;
}

export interface ChainState {
  v: 1;
  tabId: number;
  itemId: string;
  /** Title and username of the item, for the step labels (shown in the overlay already). */
  title: string;
  username: string;
  hasTotp: boolean;
  /** Origin the chain started on, and its registrable domain. */
  siteOrigin: string;
  site: string;
  provider?: ProviderId;
  /** The top frame committed a document on one of the provider's hosts. */
  visitedProvider?: boolean;
  /** Provider account (its own login item) and the email linked to the site. */
  account?: { itemId: string; email: string; hasTotp: boolean };
  autoSubmit: boolean;
  startedAt: number;
  deadline: number;
  status: ChainStatus;
  reason?: StopReason;
  /** Host that stopped the chain (`domain`). */
  host?: string;
  endedAt?: number;
  steps: ChainStep[];
  page: ChainPage;
  /** Started by a fill plan: its main form's roles and intent (for `note_fill`). */
  planned?: { roles: FieldRole[]; intent: FillIntent };
  /** The user picked the item's row in the menu: the first fill of the chain is that pick (driver.ts). */
  pick?: "menu";
  /** Not planned: the roles of the first form the chain filled, in page order, with the filter of `mainRoles` (for `note_fill`). */
  roles?: FieldRole[];
  /**
   * Exact hosts outside the site's registrable domain the chain may also run on: each one
   * added by the driver after the bridge's plan on that very origin named the chain's own item
   * as a normal match (`crossTo`). `MAX_CROSSINGS` at most.
   */
  allowed?: string[];
  /** The tab of a popup window the chain's own click on the provider's button opened (driver.ts); followed while it lives. */
  popupTabId?: number;
  /**
   * The password of a login with a code went and the site shows no form: said "signed in" since
   * then, while the chain still watches, unseen, for a code form built late.
   */
  quietAt?: number;
}

/** Hosts outside its site a chain may cross to, at most. */
export const MAX_CROSSINGS = 2;
/**
 * Pages one chain writes its password into, at most. A sign-in asks for it once; a second page
 * (a host it crossed to, a confirmation) is the margin. A page that keeps asking under a new
 * path or host each time never is a "same step back": the count stops it, as `repeat`.
 */
export const MAX_PASSWORD_FILLS = 2;

/** Steps of `s` that wrote a password (the site's or the provider's). */
function passwordFills(s: ChainState): number {
  return s.steps.filter((x) => x.kind === "fill" && (x.sig.split("|")[2] ?? "").split(",").includes("password")).length;
}

export type ChainAction =
  /** `roles`: a planned step writes only these. */
  | { type: "fill"; formRef: string; fields: FillField[]; roles?: FieldRole[] }
  | { type: "fill_provider"; formRef: string; fields: FillField[] }
  | { type: "click"; ref: string }
  /** `planned`: decided by a plan (the content script re-checks the button, no re-rendered copy). */
  | { type: "submit"; formRef: string; planned?: true }
  /** Ask the bridge for a plan of this page (`plan_fill`), then `planStep` or stop. */
  | { type: "replan" }
  | { type: "stop"; reason: StopReason }
  | { type: "done" };

export interface StepResult {
  state: ChainState;
  actions: ChainAction[];
}

export interface StartParams {
  tabId: number;
  item: Summary;
  siteOrigin: string;
  /** Sign in through this provider (a method of `item`). */
  provider?: ProviderId;
  /** The provider's own login item for the linked account. */
  providerAccount?: Summary;
  /** Per item preference (R-12); true by default. */
  autoSubmit?: boolean;
  /** Started by a fill plan. */
  planned?: { roles: FieldRole[]; intent: FillIntent };
  /** The user clicked the item's row in the menu (`StartOptions.picked`). */
  picked?: "menu";
  now: number;
}

const USER_ROLES: ReadonlySet<FieldRole> = new Set<FieldRole>(["username", "email"]);

const STOP_LABELS: Readonly<Record<StopReason, string>> = {
  domain: t("chain.domainNotAllowed"),
  captcha: t("chain.captchaDetected"),
  push: t("chain.approvalOnPhone"),
  otp: t("chain.codeRequested"),
  unknown: t("chain.unknownStep"),
  timeout: t("chain.timeLimitReached"),
  user: t("chain.stopped"),
  locked: t("chain.onepassLocked"),
  repeat: t("chain.stepRepeated"),
  account: t("chain.accountNotFound"),
};

function providerName(id: ProviderId): string {
  return PROVIDERS.find((p) => p.id === id)?.name ?? id;
}

function providerHosts(id: ProviderId | undefined): readonly string[] {
  return id ? (PROVIDERS.find((p) => p.id === id)?.hosts ?? []) : [];
}

const norm = (email: string) => email.trim().toLowerCase();

export function startChain(p: StartParams): ChainState {
  const parsed = parseOrigin(p.siteOrigin);
  const s: ChainState = {
    v: 1,
    tabId: p.tabId,
    itemId: p.item.item_id,
    title: p.item.title,
    username: p.item.subtitle,
    hasTotp: p.item.has_totp,
    siteOrigin: parsed?.origin ?? p.siteOrigin,
    site: parsed?.site ?? p.siteOrigin,
    autoSubmit: p.autoSubmit ?? true,
    startedAt: p.now,
    deadline: p.now + DEADLINE_MS,
    status: "running",
    steps: [],
    // The page the click came from is loaded already.
    page: { nav: 0, idle: true, settledAt: p.now },
  };
  if (p.planned) s.planned = { roles: [...p.planned.roles], intent: p.planned.intent };
  if (p.picked) s.pick = p.picked;
  if (p.provider) {
    s.provider = p.provider;
    // The chooser picks the account that will be filled: the chosen provider
    // item's email, which may differ from the method's (linked item fallback).
    const email = p.providerAccount?.subtitle ?? p.item.methods.find((m) => m.provider === p.provider)?.account_email ?? "";
    if (p.providerAccount) {
      s.account = { itemId: p.providerAccount.item_id, email: norm(email), hasTotp: p.providerAccount.has_totp };
    }
  }
  return s;
}

function clone(s: ChainState): ChainState {
  return structuredClone(s);
}

function end(s: ChainState, now: number, status: ChainStatus, step: Omit<ChainStep, "nav" | "at" | "sig">): ChainState {
  s.status = status;
  s.endedAt = now;
  s.page.doneAt = undefined;
  s.steps.push({ ...step, sig: "", nav: s.page.nav, at: now });
  return s;
}

/** Stops that say nothing to a user already told the sign-in is done (`quietAt`). */
const QUIET_ENDS: ReadonlySet<StopReason> = new Set<StopReason>(["domain", "timeout", "unknown"]);

function stopped(s: ChainState, reason: StopReason, now: number, host?: string): StepResult {
  if (s.quietAt !== undefined && QUIET_ENDS.has(reason)) return finished(s, now);
  const n = clone(s);
  delete n.quietAt;
  n.reason = reason;
  if (host !== undefined) n.host = host;
  const st: Omit<ChainStep, "nav" | "at" | "sig"> = { kind: "stop", label: STOP_LABELS[reason], state: "stopped" };
  if (reason === "domain" && host) st.detail = host;
  if (reason === "captcha") st.detail = t("chain.neverSolvedAutomatically");
  if (reason === "account" && s.account) st.detail = s.account.email;
  end(n, now, reason === "user" ? "stopped" : "handoff", st);
  return { state: n, actions: [{ type: "stop", reason }] };
}

/** "Arrêter" (`user`), or a stop decided by the driver (`locked`). */
export function stopChain(s: ChainState, reason: StopReason, now: number): ChainState {
  if (s.status !== "running") return s;
  return stopped(s, reason, now).state;
}

function finished(s: ChainState, now: number): StepResult {
  const n = clone(s);
  delete n.quietAt;
  const label = n.provider ? t("chain.backOnValue", { value: titleFromSite(n.site) }) : t("chain.signedIn");
  const st: Omit<ChainStep, "nav" | "at" | "sig"> = { kind: "done", label, state: "done" };
  if (n.provider) st.detail = n.site;
  end(n, now, "done", st);
  return { state: n, actions: [{ type: "done" }] };
}

/** What the page offers to the chain, before deduplication. */
type Decision =
  | { kind: "provider_click"; ref: string }
  | { kind: "account"; ref: string; email: string }
  | { kind: "otp"; form: FormInfo }
  | { kind: "fill"; form: FormInfo; fields: FillField[] }
  | { kind: "stop"; reason: StopReason };

function hasRole(f: FormInfo, roles: ReadonlySet<FieldRole> | FieldRole): boolean {
  return f.fields.some((x) => (typeof roles === "string" ? x.role === roles : roles.has(x.role)));
}

function loginForm(a: PageAnalysis): FormInfo | undefined {
  return a.forms.find((f) => (f.kind === "login" || f.kind === "otp") && (hasRole(f, USER_ROLES) || hasRole(f, "current_password")));
}

function decide(s: ChainState, a: PageAnalysis, onProvider: boolean): Decision | null {
  if (s.provider && !onProvider) {
    const b = a.providerButtons.find((x) => x.provider === s.provider);
    if (b) return { kind: "provider_click", ref: b.ref };
    // Back from the provider and the site asks to sign in again: not signed in.
    if (s.visitedProvider && loginForm(a)) return { kind: "stop", reason: "unknown" };
    // A provider chain never fills the site's own password form.
    return null;
  }
  if (onProvider && a.accountChooser.length > 0) {
    const want = s.account?.email ?? "";
    const entry = want === "" ? undefined : a.accountChooser.find((x) => norm(x.email) === want);
    // The chooser does not list the account: a precise stop, the user picks.
    return entry ? { kind: "account", ref: entry.ref, email: want } : { kind: "stop", reason: want === "" ? "unknown" : "account" };
  }
  const otp = a.forms.find((f) => hasRole(f, "otp"));
  if (otp) return { kind: "otp", form: otp };
  const login = loginForm(a);
  if (login) {
    const fields: FillField[] = [];
    if (hasRole(login, USER_ROLES)) fields.push("username");
    if (hasRole(login, "current_password")) fields.push("password");
    return { kind: "fill", form: login, fields };
  }
  return null;
}

function pathOf(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return "";
  }
}

function signature(d: Exclude<Decision, { kind: "stop" }>, host: string, url: string): string {
  const where = `${host}${pathOf(url)}`;
  switch (d.kind) {
    case "provider_click":
      return `click|${where}`;
    case "account":
      return `account|${where}|${d.email}`;
    case "otp":
      return `otp|${where}`;
    case "fill":
      return `fill|${where}|${d.fields.join(",")}`;
  }
}

function fillLabel(fields: FillField[], provider: string | null): string {
  const both = fields.includes("username") && fields.includes("password");
  if (provider) {
    if (both) return t("chain.providerUsernameAndPassword", { provider });
    return fields.includes("username") ? t("chain.providerUsernameFilled", { provider }) : t("chain.providerPasswordFilled", { provider });
  }
  if (both) return t("chain.usernameAndPasswordFilled");
  return fields.includes("username") ? t("chain.usernameFilled") : t("chain.passwordFilled");
}

/**
 * One analysis of the chain's tab; `pageOrigin` comes from `sender`.
 * `frameId` is the frame it came from (0: top frame), recorded on the step it
 * starts so the driver follows that frame's navigations.
 */
export function step(s: ChainState, a: PageAnalysis, pageOrigin: string, now: number, frameId = 0): StepResult {
  if (s.status !== "running") return { state: s, actions: [] };
  if (now >= s.deadline) return stopped(s, "timeout", now);
  const w = where(s, pageOrigin);
  if (!w.ok) return stopped(s, "domain", now, w.host);
  const onProvider = w.onProvider;
  const host = w.host;
  if (a.captcha) return stopped(s, "captcha", now);
  if (a.push) return stopped(s, "push", now);

  const d = decide(s, a, onProvider);
  const n = clone(s);
  n.page.seenAt = now;
  if (a.captchaWidget) n.page.widget = true;
  else delete n.page.widget;
  if (d === null) {
    n.page.sig = undefined;
    const last = n.steps.at(-1);
    const waitingForUser = last !== undefined && last.nav === n.page.nav && last.kind === "fill" && last.submittedAt === undefined;
    const leftPage = last !== undefined && (last.nav < n.page.nav || last.submittedAt !== undefined);
    if (!onProvider && leftPage) {
      // Back on the site without a sign-in form: done, once it stays so.
      n.page.doneAt ??= now;
      n.page.idle = false;
      if (a.signedIn === true) n.page.signedIn = true;
      else delete n.page.signedIn;
    } else {
      delete n.page.signedIn;
      n.page.doneAt = undefined;
      n.page.idle = !waitingForUser;
    }
    return { state: n, actions: [] };
  }
  n.page.doneAt = undefined;
  delete n.page.signedIn;
  delete n.quietAt;
  n.page.idle = false;
  if (d.kind === "stop") return stopped(s, d.reason, now);
  if (d.kind === "otp") {
    const hasTotp = onProvider ? (n.account?.hasTotp ?? false) : n.hasTotp;
    if (!hasTotp) return stopped(s, "otp", now);
  }

  const sig = signature(d, host, a.url);
  n.page.sig = sig;
  const prev = n.steps.find((x) => x.sig === sig);
  if (prev) {
    // Same page again: a re-analysis (same document) or the step coming back. Back beside a
    // CAPTCHA widget, the site wants its check first: said so, and the password is not blamed.
    if (prev.nav !== n.page.nav) return stopped(s, a.captchaWidget ? "captcha" : "repeat", now);
    // Spec B2: the page re-rendered the step's form before the submit reached
    // it. Not a repeat: submit the copy, once (no second fill).
    if (prev.missed && prev === n.steps.at(-1) && (d.kind === "fill" || d.kind === "otp") && n.autoSubmit) {
      delete prev.missed;
      prev.retried = true;
      prev.submittedAt = now;
      return { state: n, actions: [submitOf(n, d.form.ref, onProvider)] };
    }
    return { state: n, actions: [] };
  }

  if (d.kind === "fill" && d.fields.includes("password") && passwordFills(n) >= MAX_PASSWORD_FILLS) return stopped(s, "repeat", now);

  const pname = onProvider && n.provider ? providerName(n.provider) : null;
  const actions: ChainAction[] = [];
  const st: ChainStep = { kind: d.kind, sig, nav: n.page.nav, at: now, label: "", state: "done" };
  if (frameId !== 0) st.frameId = frameId;
  if (!onProvider) st.origin = w.origin;
  switch (d.kind) {
    case "provider_click":
      st.label = t("chain.clickedContinueWithValue", { value: providerName(n.provider ?? "google") });
      actions.push({ type: "click", ref: d.ref });
      break;
    case "account":
      st.label = t("chain.accountChosenEmail", { email: d.email });
      st.detail = t("chain.hostOfficialDomainVerified", { host });
      actions.push({ type: "click", ref: d.ref });
      break;
    case "otp":
      st.label = pname ? t("chain.pnameCodeFilled", { pname }) : t("chain.oneTimeCodeFilled");
      actions.push({ type: onProvider ? "fill_provider" : "fill", formRef: d.form.ref, fields: ["totp"] });
      break;
    case "fill":
      st.label = fillLabel(d.fields, pname);
      if (d.fields.includes("username")) st.detail = onProvider ? (n.account?.email ?? "") : n.username;
      if (!onProvider && d.fields.includes("username") && !d.fields.includes("password")) st.identifier = true;
      if (st.detail === "") delete st.detail;
      actions.push({ type: onProvider ? "fill_provider" : "fill", formRef: d.form.ref, fields: d.fields });
      break;
  }
  if ((d.kind === "otp" || d.kind === "fill") && n.autoSubmit) {
    actions.push(submitOf(n, d.form.ref, onProvider));
    st.submittedAt = now;
  }
  if ((d.kind === "otp" || d.kind === "fill") && !onProvider && !n.planned && n.roles === undefined) {
    // The analysis lists visible fields only; the driver reads them again from the page context.
    n.roles = d.form.fields.map((x) => x.role);
  }
  n.steps.push(st);
  return { state: n, actions };
}

/**
 * The chain's submit of a form. A chain a plan started submits on the site's
 * pages as the plan does (`planned`: the content script re-checks the button
 * for pay or create at the click and never takes a re-rendered copy); a
 * provider's pages and the other chains are unchanged.
 */
function submitOf(n: ChainState, formRef: string, onProvider: boolean): ChainAction {
  return n.planned && !onProvider ? { type: "submit", formRef, planned: true } : { type: "submit", formRef };
}

/** What a plan made of a page the chain did not recognize: the chain item's login group. */
export interface PlannedStep {
  formRef: string;
  /** The group's roles (only these are written). */
  roles: FieldRole[];
  /** The plan may submit (high confidence `open_chain` or `fill_and_submit`, guards passed). */
  submit: boolean;
}

/**
 * The step a plan found on a page `step` did not recognize (`replan`).
 * Recorded like any step (signature, navigation counter), so the same page
 * coming back after its submit is a `repeat`.
 */
export function planStep(s: ChainState, p: PlannedStep, url: string, pageOrigin: string, now: number, frameId = 0): StepResult {
  if (s.status !== "running") return { state: s, actions: [] };
  if (now >= s.deadline) return stopped(s, "timeout", now);
  const w = where(s, pageOrigin);
  if (!w.ok) return stopped(s, "domain", now, w.host);
  const otp = p.roles.includes("otp");
  if (otp && !s.hasTotp) return stopped(s, "otp", now);
  const fields: FillField[] = [];
  if (p.roles.includes("username") || p.roles.includes("email")) fields.push("username");
  if (p.roles.includes("current_password")) fields.push("password");
  if (otp) fields.push("totp");
  if (fields.length === 0) return stopped(s, "unknown", now);
  const sig = `plan|${w.host}${pathOf(url)}|${fields.join(",")}`;
  const n = clone(s);
  n.page.seenAt = now;
  n.page.idle = false;
  n.page.doneAt = undefined;
  delete n.quietAt;
  n.page.sig = sig;
  const prev = n.steps.find((x) => x.sig === sig);
  if (prev) return prev.nav !== n.page.nav ? stopped(s, "repeat", now) : { state: n, actions: [] };
  if (fields.includes("password") && passwordFills(n) >= MAX_PASSWORD_FILLS) return stopped(s, "repeat", now);
  const kind: StepKind = otp && fields.length === 1 ? "otp" : "fill";
  const st: ChainStep = { kind, sig, nav: n.page.nav, at: now, label: "", state: "done" };
  if (frameId !== 0) st.frameId = frameId;
  if (!w.onProvider) st.origin = w.origin;
  if (kind === "otp") st.label = t("chain.oneTimeCodeFilled");
  else {
    st.label = fillLabel(fields, null);
    if (fields.includes("username") && n.username !== "") st.detail = n.username;
    if (!w.onProvider && fields.includes("username") && !fields.includes("password")) st.identifier = true;
  }
  const actions: ChainAction[] = [{ type: "fill", formRef: p.formRef, fields, roles: [...p.roles] }];
  if (p.submit && n.autoSubmit) {
    actions.push({ type: "submit", formRef: p.formRef, planned: true });
    st.submittedAt = now;
  }
  n.steps.push(st);
  return { state: n, actions };
}

/** Steps of a chain as `note_fill` reports them (acted steps only, in order). */
export function noteSteps(s: ChainState): FillStep[] {
  const out: FillStep[] = [];
  for (const x of s.steps) if (x.kind !== "done" && x.kind !== "stop") out.push(x.kind);
  return out;
}

/** Roles and intent the chain reports at `done`. */
export function noteShape(s: ChainState): { roles: FieldRole[]; intent: FillIntent } {
  if (s.planned) return { roles: [...s.planned.roles], intent: s.planned.intent };
  return { roles: [...(s.roles ?? [])], intent: "login" };
}

/**
 * The allowed list (R-11): the site's registrable domain, the provider's exact hosts, HTTPS only.
 * A chain started on a loopback http page (a local development server) stays on that exact origin:
 * another port, or https there, is another server; and an https chain never steps down to http.
 */
function where(s: ChainState, url: string): { ok: boolean; onProvider: boolean; host: string; origin: string } {
  const p = parseOrigin(url);
  const onProvider = p !== null && p.https && providerHosts(s.provider).includes(p.host);
  const local = parseOrigin(s.siteOrigin)?.https === false;
  const onSite = p !== null && (local ? p.page && p.origin === s.siteOrigin : p.https && (p.site === s.site || (s.allowed?.includes(p.host) ?? false)));
  return { ok: onProvider || onSite, onProvider, host: p?.host ?? url.slice(0, 256), origin: p?.origin ?? "" };
}

/**
 * `s` (still running: the state before a `domain` stop) continued on the document `url` its top
 * frame committed, the host of `url` joining the chain's allow-list. Only the driver calls this,
 * once the bridge's plan on that origin named the chain's own item as a normal match. Null when
 * the chain may not cross: not https, past its deadline, a loopback chain, too many hosts.
 */
export function crossTo(s: ChainState, url: string, now: number): ChainState | null {
  const p = parseOrigin(url);
  if (s.status !== "running" || now >= s.deadline || !p?.https || parseOrigin(s.siteOrigin)?.https !== true) return null;
  if ((s.allowed?.length ?? 0) >= MAX_CROSSINGS) return null;
  const n = clone(s);
  n.allowed = [...(s.allowed ?? []), p.host];
  const moved = navigated(n, url, now);
  return moved.status === "running" ? moved : null;
}

/** The chain follows the popup tab `tabId` its click on the provider's button opened. */
export function followPopup(s: ChainState, tabId: number): ChainState {
  if (s.status !== "running" || s.provider === undefined || s.popupTabId !== undefined) return s;
  const n = clone(s);
  n.popupTabId = tabId;
  return n;
}

/**
 * The followed popup went away: the chain is back on its own tab. A page that shows nothing the
 * chain knows is not planned again there (a provider chain never fills the site's own form).
 */
export function popupClosed(s: ChainState, now: number): ChainState {
  if (s.popupTabId === undefined) return s;
  const n = clone(s);
  delete n.popupTabId;
  if (n.status === "running") n.page = { ...n.page, idle: true, settledAt: now, seenAt: now, replanned: true };
  return n;
}

/**
 * The last step's submit did not reach its form (the content script said
 * so). The step may submit a re-rendered copy once; `submittedAt` stays, so
 * a page that does not change still ends in `repeat` after `REPEAT_MS`, and
 * a second miss (the retry) is not retried.
 */
export function submitMissed(s: ChainState): ChainState {
  const last = s.steps.at(-1);
  if (s.status !== "running" || last?.submittedAt === undefined || last.retried || last.missed) return s;
  const n = clone(s);
  const l = n.steps.at(-1);
  if (l) l.missed = true;
  return n;
}

/** A new document committed in the top frame of the chain's tab, or in the frame it acts in. */
export function navigated(s: ChainState, url: string, now: number): ChainState {
  if (s.status !== "running") return s;
  const w = where(s, url);
  if (!w.ok) return stopped(s, "domain", now, w.host).state;
  const n = clone(s);
  n.page = { nav: s.page.nav + 1, idle: true };
  if (w.onProvider) n.visitedProvider = true;
  return n;
}

/** The page finished loading (`webNavigation.onCompleted`). */
export function settled(s: ChainState, now: number): ChainState {
  if (s.status !== "running" || s.page.settledAt !== undefined) return s;
  const n = clone(s);
  n.page.settledAt = now;
  return n;
}

function lastActionAt(s: ChainState): number | undefined {
  let t: number | undefined;
  for (const x of s.steps) if (x.nav === s.page.nav && (t === undefined || x.at > t)) t = x.at;
  return t;
}

function unknownDue(s: ChainState): number | null {
  if (!s.page.idle || s.page.settledAt === undefined) return null;
  // Spec B1: a page that changed since restarts the wait (fields built late).
  return Math.max(s.page.settledAt, lastActionAt(s) ?? 0, s.page.seenAt ?? 0) + UNKNOWN_MS;
}

/**
 * The site's password went, the login holds a one-time code and no code step ran yet: the next
 * page is most likely the code's, and its form may be built late.
 */
function awaitsCode(s: ChainState): boolean {
  const last = s.steps.at(-1);
  if (!s.hasTotp || s.provider !== undefined || last?.kind !== "fill" || last.submittedAt === undefined) return false;
  return (last.sig.split("|")[2] ?? "").split(",").includes("password") && !s.steps.some((x) => x.kind === "otp");
}

/** When any other sign-in would be done: the page stays without a form, its load left behind. */
function calmAt(s: ChainState, doneAt: number): number {
  const loaded = s.page.settledAt === undefined ? 0 : s.page.settledAt + UNKNOWN_MS;
  return Math.max(doneAt + DONE_SETTLE_MS, loaded);
}

/** When a sign-in that still waits for a late code form is said done (`quietAt`). */
function quietDue(s: ChainState): number | null {
  if (s.quietAt !== undefined || s.page.doneAt === undefined || s.page.signedIn || !awaitsCode(s)) return null;
  return calmAt(s, s.page.doneAt);
}

function doneDue(s: ChainState): number | null {
  // Said done already: the watch lasts what is left of `PASSWORD_WAIT_MS`, whatever page comes.
  if (s.quietAt !== undefined) return s.quietAt + PASSWORD_WAIT_MS - UNKNOWN_MS;
  if (s.page.doneAt === undefined) return null;
  // The page shows the open session: nothing more will come, done once it stays so.
  if (s.page.signedIn) return s.page.doneAt + DONE_SETTLE_MS;
  // The identifier went alone, or the password of a login with a code: the next form (password,
  // code) may be built late (delayed or client-rendered steps).
  if (s.steps.at(-1)?.identifier || awaitsCode(s)) return (s.page.settledAt ?? s.page.doneAt) + PASSWORD_WAIT_MS;
  return calmAt(s, s.page.doneAt);
}

function repeatDue(s: ChainState): number | null {
  const last = s.steps.at(-1);
  if (!last || last.submittedAt === undefined || last.nav !== s.page.nav || s.page.sig !== last.sig) return null;
  return last.submittedAt + REPEAT_MS;
}

/** Earliest time `tick` may change the state; null once the chain ended. */
export function nextDue(s: ChainState): number | null {
  if (s.status !== "running") return null;
  const dues = [s.deadline, unknownDue(s), repeatDue(s), quietDue(s), doneDue(s)];
  return Math.min(...dues.filter((x): x is number => x !== null));
}

/** Timers: deadline, unknown page, settled done, same form still there. */
export function tick(s: ChainState, now: number): StepResult {
  if (s.status !== "running") return { state: s, actions: [] };
  if (now >= s.deadline) return stopped(s, "timeout", now);
  const d = doneDue(s);
  if (d !== null && now >= d) return finished(s, now);
  const q = quietDue(s);
  if (q !== null && now >= q) {
    const n = clone(s);
    n.quietAt = now;
    return { state: n, actions: [] };
  }
  const u = unknownDue(s);
  if (u !== null && now >= u) {
    // Spec 5.3: a page the chain does not know is planned again, once per page.
    if (s.page.replanned) return stopped(s, "unknown", now);
    const n = clone(s);
    n.page.replanned = true;
    n.page.seenAt = now;
    return { state: n, actions: [{ type: "replan" }] };
  }
  const r = repeatDue(s);
  if (r !== null && now >= r) return stopped(s, s.page.widget ? "captcha" : "repeat", now);
  return { state: s, actions: [] };
}

/** The step acted on one of the provider's official hosts (its signature names the host). */
function onProviderStep(s: ChainState, x: ChainStep): boolean {
  const host = x.sig.split("|")[1]?.split("/")[0] ?? "";
  return providerHosts(s.provider).includes(host);
}

/**
 * What the chain does now, from its last step: the progress line of the
 * overlay ("Ouverture de Google…", "Choix de camille@…", "Connexion…"),
 * worded by the page in its language.
 */
export function phase(s: ChainState): ChainPhase {
  const last = s.steps.at(-1);
  if (!last) return s.provider ? "opening" : "signin";
  switch (last.kind) {
    case "provider_click":
      return "opening";
    case "account":
      return last.nav === s.page.nav ? "choosing" : "provider";
    case "otp":
    case "fill":
      if (s.provider && onProviderStep(s, last)) return last.kind === "otp" || last.sig.endsWith("password") ? "back" : "provider";
      return last.kind === "otp" ? "code" : "signin";
    default:
      return "signin";
  }
}

function whatOf(x: ChainStep): StepWhat {
  switch (x.kind) {
    case "provider_click":
      return "click";
    case "account":
      return "account";
    case "otp":
      return "otp";
    case "fill": {
      const fields = x.sig.split("|")[2] ?? "";
      return fields === "username,password" ? "both" : fields === "username" ? "user" : "password";
    }
    default:
      return "end";
  }
}

function stepView(s: ChainState, x: ChainStep): ChainStepView {
  const v: ChainStepView = { label: x.label, state: x.state, what: whatOf(x) };
  if (x.detail !== undefined) v.detail = x.detail;
  if (x.kind !== "done" && x.kind !== "stop" && onProviderStep(s, x)) v.onProvider = true;
  return v;
}

/** What the overlay shows. */
export function chainView(s: ChainState): ChainView {
  const status = s.quietAt === undefined ? s.status : "done";
  const v: ChainView = {
    itemId: s.itemId,
    status,
    steps: s.steps.map((x) => stepView(s, x)),
    title: s.title,
    site: s.site,
    origin: [...s.steps].reverse().find((x) => x.origin !== undefined)?.origin ?? s.siteOrigin,
    startedAt: s.startedAt,
    email: s.account?.email ?? s.username,
  };
  if (s.provider !== undefined) v.provider = s.provider;
  if (status === "running") v.phase = phase(s);
  if (s.reason !== undefined) v.reason = s.reason;
  if (s.host !== undefined) v.host = s.host;
  return v;
}

// ---- validation of a state read back from storage ----

class Bad extends Error {}
type Obj = Record<string, unknown>;

function obj(v: unknown): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Bad();
  return v as Obj;
}
function str(v: unknown, max = 4096): string {
  if (typeof v !== "string" || v.length > max) throw new Bad();
  return v;
}
function int(v: unknown): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) throw new Bad();
  return v;
}
function optInt(v: unknown): number | undefined {
  return v === undefined ? undefined : int(v);
}
function bool(v: unknown): boolean {
  if (typeof v !== "boolean") throw new Bad();
  return v;
}
function oneOf<T extends string>(v: unknown, all: readonly T[]): T {
  if (typeof v !== "string" || !(all as readonly string[]).includes(v)) throw new Bad();
  return v as T;
}

const STATUSES: readonly ChainStatus[] = ["running", "done", "stopped", "handoff"];
const KINDS: readonly StepKind[] = ["fill", "otp", "provider_click", "account", "done", "stop"];
const STEP_STATES: readonly StepState[] = ["pending", "active", "done", "stopped"];
const PROVIDER_IDS: readonly ProviderId[] = PROVIDERS.map((p) => p.id);

const INTENTS: readonly FillIntent[] = ["login", "signup", "reset", "otp", "checkout", "address", "ignore"];

/** Role names as the content script reports them (64 at most, the bridge's bound). */
function roles(v: unknown): FieldRole[] {
  if (!Array.isArray(v) || v.length > 64) throw new Bad();
  return v.map((r) => {
    if (typeof r !== "string" || !/^[a-z_]{1,32}$/.test(r)) throw new Bad();
    return r as FieldRole;
  });
}

function parseStep(v: unknown): ChainStep {
  const o = obj(v);
  const st: ChainStep = {
    kind: oneOf(o.kind, KINDS),
    sig: str(o.sig, 1024),
    nav: int(o.nav),
    at: int(o.at),
    label: str(o.label, 256),
    state: oneOf(o.state, STEP_STATES),
  };
  const sub = optInt(o.submittedAt);
  if (sub !== undefined) st.submittedAt = sub;
  if (o.missed !== undefined) st.missed = bool(o.missed);
  if (o.retried !== undefined) st.retried = bool(o.retried);
  if (o.identifier === true) st.identifier = true;
  const frameId = optInt(o.frameId);
  if (frameId !== undefined && frameId > 0) st.frameId = frameId;
  if (o.origin !== undefined) st.origin = str(o.origin, 2048);
  if (o.detail !== undefined) st.detail = str(o.detail, 256);
  return st;
}

/** A chain state read back from `storage.session`, or null when malformed. */
export function parseChainState(raw: unknown): ChainState | null {
  try {
    const o = obj(raw);
    if (o.v !== 1) return null;
    const pg = obj(o.page);
    const page: ChainPage = { nav: int(pg.nav), idle: bool(pg.idle) };
    const settledAt = optInt(pg.settledAt);
    if (settledAt !== undefined) page.settledAt = settledAt;
    const seenAt = optInt(pg.seenAt);
    if (seenAt !== undefined) page.seenAt = seenAt;
    if (pg.sig !== undefined) page.sig = str(pg.sig, 1024);
    const doneAt = optInt(pg.doneAt);
    if (doneAt !== undefined) page.doneAt = doneAt;
    if (pg.replanned !== undefined) page.replanned = bool(pg.replanned);
    if (pg.widget === true) page.widget = true;
    if (pg.signedIn === true) page.signedIn = true;
    if (!Array.isArray(o.steps) || o.steps.length > 64) return null;
    const s: ChainState = {
      v: 1,
      tabId: int(o.tabId),
      itemId: str(o.itemId, 128),
      title: str(o.title, 256),
      username: str(o.username, 1024),
      hasTotp: bool(o.hasTotp),
      siteOrigin: str(o.siteOrigin, 2048),
      site: str(o.site, 253),
      autoSubmit: bool(o.autoSubmit),
      startedAt: int(o.startedAt),
      deadline: int(o.deadline),
      status: oneOf(o.status, STATUSES),
      steps: o.steps.map(parseStep),
      page,
    };
    if (o.provider !== undefined) s.provider = oneOf(o.provider, PROVIDER_IDS);
    if (o.visitedProvider !== undefined) s.visitedProvider = bool(o.visitedProvider);
    if (o.account !== undefined) {
      const a = obj(o.account);
      s.account = { itemId: str(a.itemId, 128), email: str(a.email, 320), hasTotp: bool(a.hasTotp) };
    }
    if (o.reason !== undefined) s.reason = oneOf(o.reason, STOP_REASONS);
    if (o.host !== undefined) s.host = str(o.host, 2048);
    const endedAt = optInt(o.endedAt);
    if (endedAt !== undefined) s.endedAt = endedAt;
    if (o.planned !== undefined) {
      const pl = obj(o.planned);
      s.planned = { roles: roles(pl.roles), intent: oneOf(pl.intent, INTENTS) };
    }
    if (o.roles !== undefined) s.roles = roles(o.roles);
    if (o.pick !== undefined) s.pick = oneOf(o.pick, ["menu"] as const);
    if (o.allowed !== undefined) {
      if (!Array.isArray(o.allowed) || o.allowed.length > MAX_CROSSINGS) return null;
      s.allowed = o.allowed.map((h) => str(h, 253));
    }
    const popup = optInt(o.popupTabId);
    if (popup !== undefined) s.popupTabId = popup;
    const quietAt = optInt(o.quietAt);
    if (quietAt !== undefined) s.quietAt = quietAt;
    return s;
  } catch {
    return null;
  }
}
