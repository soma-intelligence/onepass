// Outgoing mail of the privacy function: ownership codes and the agent's letters. One HTTP
// adapter (Resend-compatible `POST {base}/emails`); tests use a fake. Never logs an address.
import { b64 } from "./crypto.ts";

export interface Mail {
  from: string;
  to: string;
  replyTo?: string;
  subject: string;
  text: string;
  attachments?: { filename: string; content: string }[];
}

export interface Mailer {
  send(m: Mail): Promise<boolean>;
}

export function httpMailer(baseUrl: string, apiKey: string, fetchFn: typeof fetch = fetch): Mailer {
  const url = baseUrl.replace(/\/+$/, "") + "/emails";
  const enc = new TextEncoder();
  return {
    async send(m) {
      const body = {
        from: m.from,
        to: [m.to],
        ...(m.replyTo ? { reply_to: m.replyTo } : {}),
        subject: m.subject,
        text: m.text,
        ...(m.attachments
          ? { attachments: m.attachments.map((a) => ({ filename: a.filename, content: b64(enc.encode(a.content)) })) }
          : {}),
      };
      try {
        const res = await fetchFn(url, {
          method: "POST",
          headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(15_000),
        });
        await res.body?.cancel();
        return res.ok;
      } catch {
        return false;
      }
    },
  };
}
