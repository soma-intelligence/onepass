// Cléon privacy edge function (spec docs/superpowers/specs/2026-12-04-privacy-suite-design.md,
// card OP-19): Have I Been Pwned proxy with address ownership codes, and the managed removal
// agent. Optional for self-hosters: without PRIVACY_HIBP_API_KEY or the mail secrets,
// /v1/config says so and the app hides the sections.
//
// Required secrets: PRIVACY_DB_URL (pooler, transaction mode, as onepass_privacy_api),
// PRIVACY_EMAIL_HMAC_SECRET (>= 32 characters), PRIVACY_AT_REST_KEY (32 bytes, base64),
// PRIVACY_IP_HMAC_SECRET (>= 32 characters), PRIVACY_CLIENT_IP_HEADER (sb-forwarded-for on
// hosted Supabase), PRIVACY_CRON_KEY and PRIVACY_OPERATOR_KEY (>= 32 characters).
// Optional: PRIVACY_TRUSTED_HOPS, PRIVACY_HIBP_API_KEY, PRIVACY_MAIL_API_URL,
// PRIVACY_MAIL_API_KEY, PRIVACY_CODE_FROM, PRIVACY_AGENT_ENABLED ("true"),
// PRIVACY_AGENT_SEAL_KEY (ML-KEM-1024 decapsulation key then X25519 private key, 3200 bytes
// base64; made by `newAgentSecret` in crypto.ts,
// docs/superpowers/specs/2026-12-04-privacy-suite-design.md section 7.2), PRIVACY_AGENT_FROM,
// PRIVACY_AGENT_REPLY_TO, PRIVACY_AGENT_POSTAL.
import { ipSourceFromEnv } from "../mailbox/ip.ts";
import { cronKeyFromEnv } from "../_shared/cron.ts";
import { agentKey, unb64 } from "./crypto.ts";
import { hibpClient } from "./hibp.ts";
import { httpMailer } from "./mailer.ts";
import { handler } from "./routes.ts";
import { pgStore } from "./store.ts";

function env(name: string): string | undefined {
  return Deno.env.get(name) || undefined;
}

function required(name: string, min = 1): string {
  const v = env(name);
  if (!v) throw new Error(`privacy: missing secret ${name}`);
  if (v.length < min) throw new Error(`privacy: ${name} is shorter than ${min} characters`);
  return v;
}

const enc = new TextEncoder();
const atRest = unb64(required("PRIVACY_AT_REST_KEY"));
if (atRest.length !== 32) throw new Error("privacy: PRIVACY_AT_REST_KEY must be 32 bytes");

const mailUrl = env("PRIVACY_MAIL_API_URL");
const mailKey = env("PRIVACY_MAIL_API_KEY");
const mailer = mailUrl && mailKey ? httpMailer(mailUrl, mailKey) : null;
const hibpKey = env("PRIVACY_HIBP_API_KEY");
const sealKey = env("PRIVACY_AGENT_SEAL_KEY");
const agentOn = env("PRIVACY_AGENT_ENABLED") === "true";

const handle = handler({
  store: pgStore(required("PRIVACY_DB_URL")),
  hibp: hibpKey ? hibpClient(hibpKey) : null,
  mailer,
  codeFrom: env("PRIVACY_CODE_FROM") ?? "Cléon <privacy@somalabs.me>",
  emailHmacSecret: enc.encode(required("PRIVACY_EMAIL_HMAC_SECRET", 32)),
  atRestKey: atRest,
  ipSecret: enc.encode(required("PRIVACY_IP_HMAC_SECRET", 32)),
  ipSource: ipSourceFromEnv(env("PRIVACY_CLIENT_IP_HEADER"), env("PRIVACY_TRUSTED_HOPS")),
  agent: {
    enabled: agentOn,
    key: agentOn && sealKey ? await agentKey(unb64(sealKey)) : null,
    from: env("PRIVACY_AGENT_FROM") ?? "Cléon privacy agent <agent@somalabs.me>",
    replyTo: env("PRIVACY_AGENT_REPLY_TO") ?? "agent@somalabs.me",
    postal: env("PRIVACY_AGENT_POSTAL") ?? "",
  },
  cronKey: cronKeyFromEnv(env("PRIVACY_CRON_KEY")),
  operatorKey: cronKeyFromEnv(env("PRIVACY_OPERATOR_KEY")),
  now: Date.now,
  log: (line) => console.log(JSON.stringify(line)),
});

Deno.serve((req) => handle(req));
