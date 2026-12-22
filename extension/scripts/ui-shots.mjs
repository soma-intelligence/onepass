// Dev-only visual harness: renders the built extension pages (dist/chromium)
// outside the extension with a stubbed `chrome.runtime` that answers with
// fictional fixture replies, then photographs every state in light and dark
// at the real popup and frame sizes.
//
//   npm run build:chromium && node scripts/ui-shots.mjs <out-dir> [--only name,name] [--lang fr|en]
//
// Output: <out-dir>/site/ (the harness pages, also usable with any browser
// or page inspector) and <out-dir>/<state>-<light|dark>.png. <out-dir> must be
// under extension/ or the OS temp dir; only its `site` folder is replaced, and
// only when this harness created it (marker file). Nothing here is bundled
// into the extension.
import { chromium } from "@playwright/test";
import { cpSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createReadStream, existsSync, statSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkOutDir, prepareSite, servedPath } from "./shots-paths.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const args = process.argv.slice(2);
const onlyIdx = args.indexOf("--only");
const only = onlyIdx === -1 ? null : new Set(args.splice(onlyIdx, 2)[1].split(","));
const langIdx = args.indexOf("--lang");
const lang = langIdx === -1 ? "fr" : args.splice(langIdx, 2)[1];
/** Text of the harness steps in the shot language. */
const L = (fr, en) => (lang === "en" ? en : fr);
const out = checkOutDir(args[0] ?? join(root, "test-results", "ui-shots"), root);
if (out === null) {
  console.error("the output directory must be under extension/ or the OS temp dir");
  process.exit(2);
}
const dist = join(root, "dist", "chromium");
if (!existsSync(join(dist, "popup.js"))) {
  console.error("dist/chromium is missing: run `npm run build:chromium` first");
  process.exit(2);
}

const TOKEN = "AbCdEfGhIjKlMnOpQrStUv";
/** As FRAME_WIDTHS and FRAME_HEIGHT (content/frames.ts) and PASSKEY_WINDOW (background/passkey.ts). */
const SIZE = { popup: [780, 600], menu: [380, 560], overlay: [420, 440], save: [340, 520], setup: [340, 520], passkey: [380, 430], ghost: [360, 44] };
/** The body class of each page, as in its own html file. */
const BODY = { popup: "popup", overlay: "frame island", ghost: "frame island", passkey: "frame passkey-page" };
/** Pages whose frame takes the height of their content (the content script sizes it). */
const FITTED = new Set(["menu", "overlay", "save", "setup"]);

// ---- fixture replies (fictional data only) ----
const login = (id, extra = {}) => ({
  item_id: id,
  vault_id: "v1",
  vault_name: "Personnel",
  title: "Atlas Cloud",
  subtitle: "alex@atlas.dev",
  kind: "login",
  icon_letter: "A",
  icon_color: "#14532D",
  has_password: true,
  has_totp: false,
  methods: [],
  match: "domain",
  ...extra,
});
const ITEMS = [
  login("it_01", { has_totp: true, match: "exact_host" }),
  login("it_02", { title: "Atlas Cloud (ops)", subtitle: "ops@atlas.dev", icon_letter: "AO", icon_color: "#1E3A8A" }),
  login("it_03", {
    title: "Atlas Cloud (Google)",
    subtitle: "alex.perso@example.com",
    icon_color: "#7C2D12",
    has_password: false,
    methods: [{ provider: "google", account_email: "alex.perso@example.com" }],
  }),
];
/** The longest names a vault or an account can carry: every row must stay readable with them. */
const LONG_USER = "prenom.compose.nom-de-famille-tres-long+facturation@sous-domaine.exemple-entreprise.test";
const LONG_VAULT = "Famille Dupont-Lajoie et associés, comptes partagés";
const LONG = [
  login("lg_01", { title: "Atlas Cloud, espace de production européen", subtitle: LONG_USER, vault_name: LONG_VAULT, has_totp: true }),
  login("lg_02", { title: "Atlas Cloud (ops)", subtitle: "ops@atlas.dev", vault_id: "v2", vault_name: "Atlas (travail)" }),
  login("lg_03", {
    title: "Atlas Cloud (Google)",
    subtitle: LONG_USER,
    has_password: false,
    methods: [{ provider: "google", account_email: LONG_USER }],
    account: "alex.perso@example.com",
    associated: true,
  }),
];
const LONG_VAULTS = [
  { id: "v1", name: LONG_VAULT, account: LONG_USER },
  { id: "v2", name: "Atlas (travail)", account: "alex@atlas.dev" },
];
const overlayAccount = (id, title, subtitle, extra = {}) => ({ itemId: id, title, subtitle, iconLetter: "A", iconColor: "#14532D", ...extra });
const SETUP = {
  mode: "confirm",
  issuer: "Atlas Cloud",
  account: "alex@atlas.dev",
  candidates: [{ itemId: "it_01", title: "Atlas Cloud", username: "alex@atlas.dev", hasTotp: false, associated: false }],
  selected: "it_01",
  mismatch: false,
};
const PASSKEYS = [
  { itemId: "it_01", credentialId: "c1", title: "Atlas Cloud", userName: "alex@atlas.dev", vaultName: "Personnel" },
  { itemId: "it_02", credentialId: "c2", title: "Atlas Cloud, espace de production européen", userName: LONG_USER, vaultName: LONG_VAULT },
];
const CARD = login("cd_01", { kind: "card", title: "Visa Alex Martin", subtitle: "•••• 4242", icon_letter: "V", icon_color: "#334155", has_password: false });
const VAULTS = [
  { id: "v1", name: "Personnel" },
  { id: "v2", name: "Atlas (travail)" },
];
const STEPS_RUNNING = [
  { label: L("Identifiant rempli", "Username filled"), detail: "alex@atlas.dev", state: "done" },
  { label: L("Mot de passe rempli", "Password filled"), state: "active" },
  { label: L("Code à usage unique rempli", "One-time code filled"), state: "pending" },
];

// Each state: page, its stub replies (by message type) and Playwright steps.
const STATES = {
  "popup-main": { page: "popup", replies: {} },
  "popup-detail": {
    page: "popup",
    replies: {},
    steps: async (p) => {
      await p.locator("button.row").first().click();
      await p.getByRole("button", { name: L("Afficher", "Show") }).click();
      await p.getByText("pw-Atlas-2026").waitFor();
    },
  },
  "popup-search-empty": {
    page: "popup",
    replies: { popup_search: { ok: { items: [] } } },
    steps: async (p) => {
      await p.getByPlaceholder(L("Rechercher dans Cléon", "Search Cléon")).fill("zzz");
      await p.getByText(L("Aucun résultat", "No results")).waitFor();
    },
  },
  "popup-generator": {
    page: "popup",
    replies: {},
    steps: async (p) => {
      await p.getByRole("button", { name: L("Générateur de mot de passe", "Password generator") }).click();
      await p.getByRole("button", { name: L("Historique du générateur", "Generator history") }).click();
      await p.getByText("old-Pass-1").waitFor();
    },
  },
  "popup-toast": {
    page: "popup",
    replies: {},
    steps: async (p) => {
      await p.locator("button.row").first().click();
      await p.getByRole("button", { name: L("Remplir", "Fill") }).click();
      await p.getByText(L("Rempli sur atlas-cloud.test", "Filled on atlas-cloud.test")).waitFor();
    },
  },
  "popup-generator-long": {
    page: "popup",
    replies: {
      popup_history: {
        ok: {
          entries: Array.from({ length: 10 }, (_, i) => ({ password: `essai-${i}-mauve-tissu-orbite-42-lampe-rivage-colline-sable`, kind: "memorable", at: i + 1 })),
        },
      },
    },
    steps: async (p) => {
      await p.getByRole("button", { name: L("Générateur de mot de passe", "Password generator") }).click();
      await p.getByRole("button", { name: L("Historique du générateur", "Generator history") }).click();
      await p.getByText("essai-0-mauve").waitFor();
    },
  },
  "popup-account": {
    page: "popup",
    replies: { popup_status: { ok: { locked: false, account: LONG_USER, vaults: 2 } } },
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.locator("button.account").click();
      await p.getByRole("menu").waitFor();
    },
  },
  "popup-forget": {
    page: "popup",
    replies: {},
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.locator("button.account").click();
      await p.waitForTimeout(350);
      await p.getByRole("menuitem").click();
      await p.getByRole("alertdialog").waitFor();
    },
  },
  "popup-long": {
    page: "popup",
    replies: {
      popup_status: { ok: { locked: false, account: LONG_USER, vaults: 2 } },
      popup_suggestions: { ok: { domain: "sous-domaine.exemple-entreprise.test", items: LONG } },
      popup_profile_vaults: { ok: { vaults: LONG_VAULTS, preferred: null } },
      popup_item: { ok: { summary: LONG[0], website: "https://sous-domaine.exemple-entreprise.test" } },
    },
    steps: async (p) => {
      await p.locator("button.row").first().click();
      await p.getByRole("button", { name: L("Afficher", "Show") }).waitFor();
    },
  },
  "popup-focus": {
    page: "popup",
    replies: {},
    steps: async (p) => {
      await p.locator("button.row").first().click();
      await p.getByRole("button", { name: L("Afficher", "Show") }).waitFor();
      await p.locator("button.row").first().focus();
      await p.keyboard.press("Tab");
    },
  },
  "popup-no-https": { page: "popup", replies: { popup_suggestions: { ok: { domain: null, items: [] } } } },
  "popup-unpaired": { page: "popup", replies: { popup_status: { err: "unpaired" } } },
  "popup-sas": {
    page: "popup",
    replies: { popup_status: { err: "unpaired" } },
    steps: async (p) => {
      await p.getByRole("button", { name: L("Appairer avec Cléon", "Pair with Cléon") }).click();
      await p.locator(".sas").waitFor();
    },
  },
  "popup-locked": { page: "popup", replies: { popup_status: { ok: { locked: true, account: "alex@atlas.dev", vaults: 2 } } } },
  "popup-host-missing": { page: "popup", replies: { popup_status: { err: "host_missing" } } },
  "menu-login": { page: "menu", replies: {} },
  "menu-signup": {
    page: "menu",
    replies: { menu_init: { ok: { origin: "https://atlas-cloud.test", formKind: "signup", items: [] } } },
  },
  "menu-provider": {
    page: "menu",
    replies: {
      menu_init: {
        ok: {
          origin: "https://accounts.google.com",
          formKind: "login",
          items: [
            login("g1", { title: "Google perso", subtitle: "alex.perso@example.com", icon_letter: "G", icon_color: "#1E3A8A" }),
            login("g2", { title: "Google pro", subtitle: "alex.pro@example.com", icon_letter: "G", icon_color: "#7C2D12" }),
          ],
          linked: { itemId: "g1", site: "atlas-cloud.test" },
        },
      },
    },
  },
  "menu-card": { page: "menu", replies: { menu_init: { ok: { origin: "https://atlas-cloud.test", formKind: "card", items: [CARD] } } } },
  "menu-long": { page: "menu", replies: { menu_init: { ok: { origin: "https://sous-domaine.exemple-entreprise.test", formKind: "login", items: LONG } } } },
  "menu-one": { page: "menu", replies: { menu_init: { ok: { origin: "https://atlas-cloud.test", formKind: "login", items: [ITEMS[0]] } } } },
  "menu-locked": { page: "menu", replies: { menu_init: { err: "locked" }, menu_resume: { err: "expired" } } },
  "overlay-idle": { page: "overlay", replies: {} },
  "overlay-one": {
    page: "overlay",
    replies: { overlay_init: { ok: { origin: "https://atlas-cloud.test", accounts: [overlayAccount("it_01", "Atlas Cloud", "alex@atlas.dev")], chain: null } } },
  },
  "overlay-many": {
    page: "overlay",
    replies: {
      overlay_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          accounts: [
            overlayAccount("it_01", "Atlas Cloud, espace de production européen", LONG_USER),
            overlayAccount("it_02", "Atlas Cloud (ops)", "ops@atlas.dev"),
            overlayAccount("it_03", "Atlas Cloud (compta)", "compta@atlas.dev"),
            overlayAccount("it_04", "Atlas Cloud (test)", LONG_USER),
          ],
          chain: null,
        },
      },
    },
  },
  "overlay-many-open": {
    page: "overlay",
    replies: {
      overlay_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          accounts: [
            overlayAccount("it_01", "Atlas Cloud", "alex@atlas.dev"),
            overlayAccount("it_02", "Atlas Cloud (ops)", "ops@atlas.dev"),
            overlayAccount("it_03", "Atlas Cloud (compta)", LONG_USER),
          ],
          chain: null,
        },
      },
    },
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.locator(".ov-others").click();
      await p.waitForTimeout(350);
    },
  },
  "overlay-running": {
    page: "overlay",
    replies: {
      overlay_init: { ok: { origin: "https://atlas-cloud.test", accounts: [], chain: { itemId: "it_01", status: "running", steps: STEPS_RUNNING } } },
      overlay_state: { ok: { chain: { itemId: "it_01", status: "running", steps: STEPS_RUNNING } } },
    },
  },
  "overlay-stopped": {
    page: "overlay",
    replies: {
      overlay_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          accounts: [],
          chain: {
            itemId: "it_01",
            status: "handoff",
            reason: "captcha",
            steps: [
              { label: L("Identifiant rempli", "Username filled"), detail: "alex@atlas.dev", state: "done" },
              { label: L("Mot de passe rempli", "Password filled"), state: "stopped" },
              { label: L("Code à usage unique rempli", "One-time code filled"), state: "pending" },
            ],
          },
        },
      },
    },
  },
  "overlay-done": {
    page: "overlay",
    replies: {
      overlay_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          accounts: [],
          chain: { itemId: "it_01", status: "done", steps: STEPS_RUNNING.map((s) => ({ ...s, state: "done" })) },
        },
      },
    },
  },
  "save-new": { page: "save", replies: {} },
  "save-more": {
    page: "save",
    replies: {},
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: L("Options", "Options") }).click();
    },
  },
  "save-update": {
    page: "save",
    replies: {
      save_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          site: "atlas-cloud.test",
          kind: "login",
          status: "update",
          title: "Atlas Cloud",
          username: "alex@atlas.dev",
          update: { itemId: "it_01", title: "Atlas Cloud" },
          vaults: VAULTS,
        },
      },
    },
  },
  "save-edit": {
    page: "save",
    replies: {},
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: "Options" }).click();
      await p.waitForTimeout(350);
      await p.getByRole("menuitem", { name: L("Modifier avant d'enregistrer", "Edit before saving") }).click();
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: L("Afficher", "Show") }).click();
      await p.getByText("pw-Atlas-2026").waitFor();
    },
  },
  "save-link": {
    page: "save",
    replies: {
      save_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          site: "atlas-cloud.test",
          kind: "provider_link",
          status: "new",
          title: "Atlas Cloud",
          username: "",
          vaults: VAULTS,
          provider: { id: "google", email: "alex.perso@example.com" },
        },
      },
    },
  },
  "save-saved": {
    page: "save",
    replies: {},
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: L("Enregistrer", "Save"), exact: true }).click();
      await p.getByText(L(/^Enregistré dans /, /^Saved in /)).waitFor();
    },
  },
  "save-vaults": {
    page: "save",
    replies: {},
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: L("Coffre : Personnel", "Vault: Personnel") }).click();
      await p.getByRole("listbox").waitFor();
    },
  },
  "save-accounts": {
    page: "save",
    replies: {
      save_init: {
        ok: {
          origin: "https://linear.app",
          site: "linear.app",
          kind: "login",
          status: "new",
          title: "Linear",
          username: "alex@atlas.dev",
          vaults: [
            { id: "v1", name: "Personnel", account: "alex@atlas.dev" },
            { id: "v2", name: "Atlas (travail)", account: "alex@atlas.dev" },
            { id: "v3", name: "Equipe", account: "alex@atlas-cloud.test" },
          ],
          defaultVault: "v2",
        },
      },
    },
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: /Atlas \(travail\)/ }).click();
      await p.getByRole("listbox").waitFor();
    },
  },
  "save-locked": {
    page: "save",
    replies: {
      save_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          site: "atlas-cloud.test",
          kind: "login",
          status: "new",
          title: "Atlas Cloud",
          username: "alex.new@atlas.dev",
          vaults: [],
          locked: true,
        },
      },
    },
  },
  "save-long": {
    page: "save",
    replies: {
      save_init: {
        ok: {
          origin: "https://sous-domaine.exemple-entreprise.test",
          site: "sous-domaine.exemple-entreprise.test",
          kind: "login",
          status: "new",
          title: "Exemple Entreprise",
          username: LONG_USER,
          vaults: LONG_VAULTS,
        },
      },
    },
  },
  "save-card": {
    page: "save",
    replies: {
      save_init: {
        ok: {
          origin: "https://atlas-cloud.test",
          site: "atlas-cloud.test",
          kind: "card",
          status: "new",
          title: "Atlas Cloud",
          username: "",
          vaults: VAULTS,
          card: { last4: "1111", exp: "04/29", holder: "Alex Martin" },
        },
      },
    },
  },
  "save-pill": {
    page: "save",
    replies: {},
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: L("Plus tard", "Later") }).click();
      await p.locator(".save-pill").waitFor();
    },
  },
  "setup-confirm": { page: "setup", replies: {} },
  "setup-list": {
    page: "setup",
    replies: {
      setup_init: {
        ok: {
          ...SETUP,
          candidates: [
            { itemId: "it_01", title: "Atlas Cloud", username: "alex@atlas.dev", hasTotp: false, associated: false },
            { itemId: "it_02", title: "Atlas Cloud, espace de production européen", username: LONG_USER, hasTotp: true, associated: true },
          ],
        },
      },
    },
  },
  "setup-paste": { page: "setup", replies: { setup_init: { ok: { ...SETUP, mode: "paste" } } } },
  "setup-replace": {
    page: "setup",
    replies: { setup_save: { ok: { status: "exists" } } },
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: L("Ajouter", "Add") }).click();
      await p.getByRole("button", { name: L("Remplacer", "Replace") }).waitFor();
    },
  },
  "setup-saved": {
    page: "setup",
    replies: {},
    steps: async (p) => {
      await p.waitForTimeout(350);
      await p.getByRole("button", { name: L("Ajouter", "Add") }).click();
      await p.locator(".sc-code").waitFor();
    },
  },
  "setup-codes": { page: "setup", replies: { setup_init: { ok: { ...SETUP, mode: "codes", codeCount: 10 } } } },
  "passkey-get": { page: "passkey", replies: { passkey_init: { ok: { kind: "get", origin: "https://atlas-cloud.test", rpId: "atlas-cloud.test", accounts: PASSKEYS } } } },
  "passkey-create": {
    page: "passkey",
    replies: {
      passkey_init: {
        ok: { kind: "create", origin: "https://atlas-cloud.test", rpId: "atlas-cloud.test", accounts: [], userName: LONG_USER, vaults: LONG_VAULTS.map(({ id, name }) => ({ id, name })) },
      },
    },
  },
  ghost: { page: "ghost", replies: {} },
  "popup-pending": {
    page: "popup",
    replies: {
      popup_pending: {
        ok: {
          pending: [
            { id: "AbCdEfGhIjKlMnOpQrStUw", origin: "https://linear.app", site: "linear.app", username: "alex.new@atlas.dev", status: "new" },
            { id: "AbCdEfGhIjKlMnOpQrStUx", origin: "https://atlas-cloud.test", site: "atlas-cloud.test", username: "alex@atlas.dev", status: "update", title: "Atlas Cloud" },
          ],
        },
      },
    },
    steps: async (p) => {
      await p.getByText(L("Enregistrer le login pour linear.app ?", "Save login for linear.app?")).waitFor();
    },
  },
};

const DEFAULTS = {
  popup_status: { ok: { locked: false, account: "alex@atlas.dev", vaults: 2 } },
  popup_suggestions: { ok: { domain: "atlas-cloud.test", items: ITEMS } },
  popup_profile_vaults: { ok: { vaults: VAULTS, preferred: null } },
  popup_item: { ok: { summary: ITEMS[0], website: "https://atlas-cloud.test" } },
  popup_reveal: { ok: { value: "pw-Atlas-2026" } },
  popup_totp: { ok: { code: "703083", remaining: 18 } },
  popup_fill: { ok: { domain: "atlas-cloud.test" } },
  popup_fill_generated: { ok: { domain: "atlas-cloud.test" } },
  popup_search: { ok: { items: [ITEMS[1]] } },
  popup_generate: { ok: { password: "kTr7-vapo2-Xeline.9q", entropy_bits: 92 } },
  popup_history: {
    ok: {
      entries: [
        { password: "old-Pass-1", kind: "random", at: 1 },
        { password: "mauve-tissu-orbite-42", kind: "memorable", at: 2 },
      ],
    },
  },
  menu_preview: { ok: { password: "kTr7-vapo2-Xeline.9q", strength: 4, length: 20, profile: { length: 20, symbols: true } } },
  popup_pair_auto: { ok: { paired: false } },
  popup_pair_start: { ok: { sas: "482 913" } },
  menu_init: { ok: { origin: "https://atlas-cloud.test", formKind: "login", items: ITEMS } },
  overlay_init: {
    ok: {
      origin: "https://atlas-cloud.test",
      accounts: [
        { itemId: "it_01", title: "Atlas Cloud", subtitle: "alex@atlas.dev", iconLetter: "A", iconColor: "#14532D" },
        {
          itemId: "it_03",
          title: L("Se connecter avec Google", "Sign in with Google"),
          subtitle: "alex.perso@example.com",
          iconLetter: "G",
          iconColor: "#1E3A8A",
          provider: "google",
          email: "alex.perso@example.com",
        },
      ],
      chain: null,
    },
  },
  overlay_state: { ok: { chain: null } },
  save_init: {
    ok: {
      origin: "https://atlas-cloud.test",
      site: "atlas-cloud.test",
      kind: "login",
      status: "new",
      title: "Atlas Cloud",
      username: "alex.new@atlas.dev",
      vaults: VAULTS,
    },
  },
  setup_init: { ok: SETUP },
  setup_save: { ok: { status: "saved", code: "703083", remaining: 18 } },
  ghost_init: {
    ok: {
      password: "kTr7-vapo2-Xeline.9q",
      strength: 4,
      length: 20,
      metrics: { fontFamily: null, fontSize: 15, lineHeight: 20, paddingLeft: 12, paddingRight: 8, textAlign: "left", box: { x: 0, y: 0, width: 360, height: 44 } },
    },
  },
  save_reveal: { ok: { password: "pw-Atlas-2026" } },
  save_generate: { ok: { password: "kTr7-vapo2-Xeline.9q" } },
};

// ---- harness site ----
mkdirSync(out, { recursive: true });
let site;
try {
  site = prepareSite(out);
} catch (e) {
  console.error(e instanceof Error ? e.message : String(e));
  process.exit(2);
}
for (const f of ["theme.css", "popup.js", "menu.js", "overlay.js", "save.js", "setup.js", "passkey.js", "ghost.js"]) cpSync(join(dist, f), join(site, f));

const stub = (replies) => `"use strict";
// Harness stub: a fake extension runtime with fixture replies.
(() => {
  const replies = ${JSON.stringify({ ...DEFAULTS, ...replies })};
  globalThis.chrome = {
    runtime: { id: "harness", sendMessage: async (m) => structuredClone(replies[m.type] ?? { ok: {} }) },
    i18n: { getUILanguage: () => ${JSON.stringify(lang === "en" ? "en-US" : "fr-FR")} },
    storage: { local: { get: async () => ({}), set: async () => undefined } },
  };
  history.replaceState(null, "", "#${TOKEN}");
})();
`;

for (const [name, s] of Object.entries(STATES)) {
  writeFileSync(join(site, `${name}.stub.js`), stub(s.replies));
  writeFileSync(
    join(site, `${name}.html`),
    `<!doctype html>
<html lang="${lang}">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Cléon</title>
    <link rel="stylesheet" href="theme.css" />
  </head>
  <body class="${BODY[s.page] ?? "frame"}">
    <div id="root"></div>
    <script src="${name}.stub.js"></script>
    <script src="${s.page}.js"></script>
  </body>
</html>
`,
  );
}

// ---- photographs ----
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css" };
const server = createServer((req, res) => {
  const f = servedPath(site, new URL(req.url, "http://x").pathname);
  if (f === null || !existsSync(f) || statSync(f).isDirectory()) {
    res.writeHead(404);
    res.end();
    return;
  }
  res.writeHead(200, { "content-type": MIME[extname(f)] ?? "application/octet-stream" });
  createReadStream(f).pipe(res);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}`;

// The full build, the one the e2e suite needs anyway (no separate headless shell).
const failed = [];
const browser = await chromium.launch({ channel: "chromium" });
try {
  for (const [name, s] of Object.entries(STATES)) {
    if (only && !only.has(name)) continue;
    for (const scheme of ["light", "dark"]) {
      const [width, height] = SIZE[s.page];
      const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2, colorScheme: scheme });
      page.setDefaultTimeout(5000);
      // The fictional sites have no icon, and nothing is asked of the network.
      await page.route((u) => u.hostname !== "127.0.0.1", (r) => r.abort());
      await page.goto(`${base}/${name}.html`);
      await page.waitForTimeout(150);
      if (s.steps) {
        try {
          await s.steps(page);
        } catch (e) {
          // One broken state does not hide the others: it is photographed as it stands, and named.
          failed.push(`${name} (${scheme}): ${e instanceof Error ? e.message.split("\n")[0] : e}`);
        }
      }
      if (await page.evaluate(() => document.body.classList.contains("compact"))) await page.setViewportSize({ width: 380, height: 420 });
      if (FITTED.has(s.page)) {
        const fit = await page.evaluate(() => Math.ceil(document.querySelector("#root > *")?.scrollHeight ?? 0));
        if (fit > 0) await page.setViewportSize({ width, height: Math.min(fit, height) });
      }
      // A transparent frame: the page behind it, so its own shadow shows.
      if ((BODY[s.page] ?? "").includes("island")) await page.addStyleTag({ content: `html { background: ${scheme === "dark" ? "#3a3f4a" : "#dfe3ea"} !important; }` });
      await page.mouse.move(0, 0);
      await page.waitForTimeout(120);
      await page.screenshot({ path: join(out, `${name}-${scheme}${lang === "fr" ? "" : `-${lang}`}.png`) });
      await page.close();
    }
    console.log(`shot ${name}`);
  }
} finally {
  await browser.close();
  server.close();
}
console.log(`screenshots in ${out}`);
if (failed.length > 0) {
  console.error(`steps failed:\n${failed.join("\n")}`);
  process.exitCode = 1;
}
