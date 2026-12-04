// Have I Been Pwned client (API v3, breachedaccount). The key never leaves the server, the
// address is in the URL path, so nothing here ever logs a URL or an address.

export interface Breach {
  name: string;
  title: string;
  domain: string;
  breach_date: string;
  added_date: string;
  pwn_count: number;
  data_classes: string[];
  is_verified: boolean;
  is_fabricated: boolean;
  is_spam_list: boolean;
  description: string;
}

export type HibpResult =
  | { kind: "ok"; breaches: Breach[] }
  | { kind: "rate"; retryAfter: number }
  | { kind: "error"; status: number };

export interface Hibp {
  breachedAccount(email: string): Promise<HibpResult>;
}

export const USER_AGENT = "Cleon-Privacy/1 (+https://somalabs.me)";
const BASE = "https://haveibeenpwned.com/api/v3/breachedaccount/";
const MAX_DESCRIPTION = 1000;

/** Text of an HIBP description: tags dropped, the common entities decoded, at most 1,000 characters. */
export function plainText(html: string): string {
  const text = html
    .replace(/<[^>]*>/g, "")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
  return text.length > MAX_DESCRIPTION ? text.slice(0, MAX_DESCRIPTION - 1) + "…" : text;
}

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

export function mapBreach(raw: Record<string, unknown>): Breach | null {
  const name = str(raw.Name);
  if (!name) return null;
  return {
    name,
    title: str(raw.Title) || name,
    domain: str(raw.Domain).toLowerCase(),
    breach_date: str(raw.BreachDate),
    added_date: str(raw.AddedDate),
    pwn_count: typeof raw.PwnCount === "number" ? raw.PwnCount : 0,
    data_classes: Array.isArray(raw.DataClasses) ? raw.DataClasses.filter((c) => typeof c === "string") : [],
    is_verified: raw.IsVerified === true,
    is_fabricated: raw.IsFabricated === true,
    is_spam_list: raw.IsSpamList === true,
    description: plainText(str(raw.Description)),
  };
}

export function hibpClient(apiKey: string, fetchFn: typeof fetch = fetch): Hibp {
  return {
    async breachedAccount(email) {
      let res: Response;
      try {
        res = await fetchFn(BASE + encodeURIComponent(email) + "?truncateResponse=false", {
          headers: { "hibp-api-key": apiKey, "user-agent": USER_AGENT, accept: "application/json" },
          signal: AbortSignal.timeout(15_000),
        });
      } catch {
        return { kind: "error", status: 0 };
      }
      if (res.status === 404) {
        await res.body?.cancel();
        return { kind: "ok", breaches: [] };
      }
      if (res.status === 429 || res.status === 503) {
        await res.body?.cancel();
        const after = Number(res.headers.get("retry-after") ?? "");
        return { kind: "rate", retryAfter: Number.isFinite(after) && after > 0 ? Math.ceil(after) + 1 : 60 };
      }
      if (res.status !== 200) {
        await res.body?.cancel();
        return { kind: "error", status: res.status };
      }
      let list: unknown;
      try {
        list = await res.json();
      } catch {
        return { kind: "error", status: 502 };
      }
      if (!Array.isArray(list)) return { kind: "error", status: 502 };
      const breaches = list
        .map((b) => (b && typeof b === "object" ? mapBreach(b as Record<string, unknown>) : null))
        .filter((b): b is Breach => b !== null);
      return { kind: "ok", breaches };
    },
  };
}
