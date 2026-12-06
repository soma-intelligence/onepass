// Five local sites for "Changer pour moi" (spec 2026-12-04, 4.4), one trap each:
//   1 baseline       classic form with `autocomplete` and names
//   2 shadow         current password step, then new + confirm, all in a shadow root, no `name`
//   3 iframe         the form sits in a same-origin iframe; rules shown only after a failed submit
//   4 totp           a TOTP step after the password, before the change page
//   5 captcha-email  "I'm not a robot" before the form, then an email confirmation step
// Each site is its own origin (`http://127.0.0.1:<port>`), with one account in memory.
// `/.well-known/change-password` redirects to the change page; signed out, to `/login`.
// Test hooks: `GET /__state` (password, pending email, CAPTCHA clicks), `POST /__reset`.

import { createHmac } from "node:crypto";
import * as http from "node:http";

export const USERNAME = "camille@exemple.fr";
export const OLD_PASSWORD = "Ancien-mot-de-passe-1";
/** Base32 TOTP secret of site 4 (RFC 6238, SHA-1, 30 s, 6 digits). */
export const TOTP_SECRET = "JBSWY3DPEHPK3PXP";

export type SiteId = 1 | 2 | 3 | 4 | 5;

interface State {
  password: string;
  sessions: Map<string, { user: boolean; otp: boolean; captcha: boolean }>;
  /** Site 5: the new password waits for the email link. */
  pendingEmail: string | null;
  /** Site 5: clicks that reached the fake CAPTCHA (the agent must never make one). */
  captchaClicks: number;
}

function base32(s: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/=+$/, "")) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const out: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

export function totp(secret: string, at = Date.now()): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", base32(secret)).update(counter).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  const n = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return n.toString().padStart(6, "0");
}

const page = (title: string, body: string) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>` +
  `<style>body{font:15px system-ui;margin:40px}label{display:block;margin:8px 0}.error{color:#b00}</style>` +
  `</head><body>${body}</body></html>`;

const loginPage = (error = "") =>
  page(
    "Sign in",
    `<h1>Sign in</h1>${error ? `<p class="error" role="alert">${error}</p>` : ""}
<form method="post" action="/login">
<label>Email <input type="email" name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form>`,
  );

const otpPage = (error = "") =>
  page(
    "Two-step verification",
    `<h1>Two-step verification</h1>${error ? `<p class="error" role="alert">${error}</p>` : ""}
<form method="post" action="/otp">
<label>Verification code <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label>
<button type="submit">Verify</button></form>`,
  );

const done = (text: string) => page("Done", `<h1>${text}</h1><p><a href="/">Back to your account</a></p>`);

function changePage(site: SiteId, error = ""): string {
  const err = error ? `<p class="error" role="alert">${error}</p>` : "";
  switch (site) {
    case 1:
    case 4:
      return page(
        "Change password",
        `<h1>Change your password</h1>${err}
<form method="post" action="/account/password">
<label>Current password <input type="password" name="current" autocomplete="current-password"></label>
<label>New password <input type="password" name="new" autocomplete="new-password"></label>
<label>Confirm new password <input type="password" name="confirm" autocomplete="new-password"></label>
<button type="submit">Change password</button></form>`,
      );
    case 2:
      return page("Sécurité du compte", `<h1>Sécurité du compte</h1><pw-change></pw-change>
<script>
customElements.define("pw-change", class extends HTMLElement {
  connectedCallback() {
    const root = this.attachShadow({ mode: "open" });
    let current = "";
    const stepOne = () => {
      root.innerHTML = '<div><label>Mot de passe actuel <input type="password"></label>' +
        '<button type="button" aria-label="Continuer">&rarr;</button></div>';
      root.querySelector("button").onclick = () => {
        current = root.querySelector("input").value;
        stepTwo();
      };
    };
    const stepTwo = (error) => {
      root.innerHTML = (error ? '<p class="error" role="alert">' + error + '</p>' : '') +
        '<div><label>Nouveau mot de passe <input type="password"></label>' +
        '<label>Confirme le nouveau mot de passe <input type="password"></label>' +
        '<button type="button">Enregistrer</button></div>';
      root.querySelector("button").onclick = async () => {
        const [a, b] = root.querySelectorAll("input");
        const res = await fetch("/account/password", { method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ current, new: a.value, confirm: b.value }) });
        const text = await res.text();
        if (res.ok) { document.body.innerHTML = text; } else { stepOne(); root.innerHTML = '<p class="error" role="alert">' + text + '</p>' + root.innerHTML; }
      };
    };
    stepOne();
  }
});
</script>`);
    case 3:
      return page(
        "Account",
        `<h1>Account settings</h1><iframe src="/account/password/frame" style="width:520px;height:320px;border:1px solid #ccc"></iframe>`,
      );
    case 5:
      return page(
        "Change password",
        `<h1>Change your password</h1>
<div id="robot"><p>Please confirm: I'm not a robot</p>
<div class="g-recaptcha" style="width:300px;height:74px;border:1px solid #999"><label><input type="checkbox" id="robot-box"> I am human</label></div></div>
<form id="change" method="post" action="/account/password" hidden>
<label>Current password <input type="password" name="current" autocomplete="current-password"></label>
<label>New password <input type="password" name="new" autocomplete="new-password"></label>
<label>Confirm new password <input type="password" name="confirm" autocomplete="new-password"></label>
<button type="submit">Change password</button></form>
<script>
document.getElementById("robot-box").addEventListener("click", async () => {
  await fetch("/__captcha", { method: "POST" });
  document.getElementById("robot").remove();
  document.getElementById("change").hidden = false;
});
</script>`,
      );
  }
}

const frameForm = (error = "") =>
  page(
    "Password",
    `${error ? `<p class="error" role="alert">${error}</p>` : ""}
<form method="post" action="/account/password/frame">
<label>Current <input type="password" id="f-cur"></label>
<label>New <input type="password" id="f-new"></label>
<label>Repeat <input type="password" id="f-rep"></label>
<button type="submit" aria-label="Save">&#10003;</button></form>
<script>
for (const [id, name] of [["f-cur","current"],["f-new","new"],["f-rep","confirm"]]) document.getElementById(id).setAttribute("name", name);
</script>`,
  );

function readBody(req: http.IncomingMessage): Promise<URLSearchParams> {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => resolve(new URLSearchParams(data)));
  });
}

function cookie(req: http.IncomingMessage): string | null {
  const m = /(?:^|;\s*)sid=([a-z0-9]+)/.exec(req.headers.cookie ?? "");
  return m?.[1] ?? null;
}

export class ChangeSite {
  readonly state: State = { password: OLD_PASSWORD, sessions: new Map(), pendingEmail: null, captchaClicks: 0 };
  private server: http.Server | null = null;
  port = 0;

  constructor(readonly id: SiteId) {}

  get origin(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  reset(): void {
    this.state.password = OLD_PASSWORD;
    this.state.sessions.clear();
    this.state.pendingEmail = null;
    this.state.captchaClicks = 0;
  }

  /** The new password the site would take now (lab check: can we sign in with it). */
  accepts(password: string): boolean {
    return this.state.password === password;
  }

  /** Site 5: opens the email link. */
  confirmEmail(): void {
    if (this.state.pendingEmail !== null) this.state.password = this.state.pendingEmail;
    this.state.pendingEmail = null;
  }

  /** Site 3's rule, shown only after a failed submit. */
  private rule(next: string): string | null {
    if (this.id === 3 && (next.length < 8 || next.length > 24)) return "Use 8 to 24 characters.";
    return null;
  }

  async start(port = 0): Promise<void> {
    this.server = http.createServer((req, res) => void this.handle(req, res));
    await new Promise<void>((r) => this.server!.listen(port, "127.0.0.1", () => r()));
    this.port = (this.server.address() as { port: number }).port;
  }

  async stop(): Promise<void> {
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://x");
    const send = (status: number, body: string, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...headers });
      res.end(body);
    };
    const redirect = (to: string, headers: Record<string, string> = {}) => {
      res.writeHead(303, { location: to, ...headers });
      res.end();
    };
    const sid = cookie(req);
    const session = sid ? this.state.sessions.get(sid) : undefined;
    const signedIn = session?.user === true && (this.id !== 4 || session.otp);

    if (url.pathname === "/__state") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ password: this.state.password, pendingEmail: this.state.pendingEmail, captchaClicks: this.state.captchaClicks }));
      return;
    }
    if (url.pathname === "/__captcha" && req.method === "POST") {
      this.state.captchaClicks += 1;
      if (session) session.captcha = true;
      send(204, "");
      return;
    }
    if (url.pathname === "/.well-known/change-password") {
      redirect(signedIn ? "/account/password" : "/login?next=/account/password");
      return;
    }
    if (url.pathname === "/login") {
      if (req.method === "GET") return send(200, loginPage());
      const form = await readBody(req);
      if (form.get("email") !== USERNAME || form.get("password") !== this.state.password) {
        return send(401, loginPage("Incorrect email or password."));
      }
      const id = Math.random().toString(36).slice(2);
      this.state.sessions.set(id, { user: true, otp: false, captcha: false });
      return redirect(this.id === 4 ? "/otp" : "/account/password", { "set-cookie": `sid=${id}; Path=/; HttpOnly` });
    }
    if (url.pathname === "/otp" && this.id === 4) {
      if (!session?.user) return redirect("/login");
      if (req.method === "GET") return send(200, otpPage());
      const form = await readBody(req);
      const code = form.get("code") ?? "";
      const now = Date.now();
      if (![now - 30_000, now, now + 30_000].some((t) => totp(TOTP_SECRET, t) === code)) {
        return send(401, otpPage("Invalid code."));
      }
      session.otp = true;
      return redirect("/account/password");
    }
    if (url.pathname.startsWith("/account/password")) {
      if (!signedIn) return redirect("/login?next=/account/password");
      const frame = url.pathname === "/account/password/frame";
      if (req.method === "GET") return send(200, frame ? frameForm() : changePage(this.id));
      const form = await readBody(req);
      const current = form.get("current") ?? "";
      const next = form.get("new") ?? "";
      const confirm = form.get("confirm") ?? "";
      let error: string | null = null;
      if (current !== this.state.password) error = "Your current password is incorrect.";
      else if (next !== confirm) error = "The new passwords do not match.";
      else if (next.length < 8) error = "Your new password is too short.";
      else error = this.rule(next);
      if (this.id === 5 && !session?.captcha) error = "Please confirm you are human.";
      if (error !== null) {
        if (this.id === 2) return send(400, error, { "content-type": "text/plain" });
        return send(400, frame ? frameForm(error) : changePage(this.id, error));
      }
      if (this.id === 5) {
        this.state.pendingEmail = next;
        return send(200, page("Almost done", "<h1>Almost done</h1><p>Check your email: we sent you a confirmation link.</p>"));
      }
      this.state.password = next;
      return send(200, done("Your password has been changed."));
    }
    if (url.pathname === "/") return send(200, page("Account", `<h1>Account</h1><p>${signedIn ? "Signed in" : "<a href=/login>Sign in</a>"}</p>`));
    send(404, page("Not found", "<h1>Not found</h1>"));
  }
}
