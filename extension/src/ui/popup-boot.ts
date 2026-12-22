// What makes the toolbar popup open at once and always show something:
//
// - the shape of the last popup (`PopupCache`), read synchronously before the first paint, so the
//   popup opens at its final size with its list skeleton instead of growing from the small
//   message size once the worker answers. Non-secret UI state only: which shell (the list or the
//   locked screen) and how many rows. No account, no site, no title, no secret.
// - `resilientSend`: the popup's reads (status, suggestions...) are sent again when the worker
//   was not there to answer (a service worker or a Safari background page waking up drops the
//   first message), and give up with `timeout` instead of a spinner that never ends.
import type { UiToBg } from "../shared/messages";
import type { Send, Timers } from "./components";

/** `localStorage` key of the popup's last shape. */
export const POPUP_CACHE_KEY = "cleon.popup.v1";
/** Most skeleton rows drawn (the list shows about this many without scrolling). */
export const SKELETON_MAX_ROWS = 6;

export type PopupShell = "main" | "locked";

export interface PopupCache {
  shell: PopupShell;
  /** Suggestion rows of the last list (0 to SKELETON_MAX_ROWS). */
  rows: number;
}

export interface PopupCacheStore {
  read(): PopupCache | null;
  /** null forgets the shape (an unpaired or missing app shows the neutral mark next time). */
  write(c: PopupCache | null): void;
}

/** The stored value strictly, else null. */
export function parsePopupCache(raw: string | null): PopupCache | null {
  if (raw === null || raw.length > 64) return null;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  if (r.shell !== "main" && r.shell !== "locked") return null;
  if (typeof r.rows !== "number" || !Number.isInteger(r.rows) || r.rows < 0 || r.rows > SKELETON_MAX_ROWS) return null;
  return { shell: r.shell, rows: r.rows };
}

type SyncStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

/** The cache in `storage` (the popup's `localStorage`); a store that does nothing without one. */
export function popupCacheStore(storage: SyncStorage | undefined | null): PopupCacheStore {
  return {
    read() {
      try {
        return storage ? parsePopupCache(storage.getItem(POPUP_CACHE_KEY)) : null;
      } catch {
        return null;
      }
    },
    write(c) {
      try {
        if (!storage) return;
        if (c === null) storage.removeItem(POPUP_CACHE_KEY);
        else storage.setItem(POPUP_CACHE_KEY, JSON.stringify({ shell: c.shell, rows: Math.min(Math.max(Math.trunc(c.rows), 0), SKELETON_MAX_ROWS) }));
      } catch {
        // Storage full or refused: the popup opens with the neutral mark.
      }
    },
  };
}

/** Requests that read and change nothing: safe to send again. Gestures (fill, unlock, pairing) never are. */
export const READ_TYPES: ReadonlySet<UiToBg["type"]> = new Set<UiToBg["type"]>([
  "popup_status",
  "popup_suggestions",
  "popup_pending",
  "popup_vault",
  "popup_search",
  "popup_item",
  "popup_history",
  "popup_profile_vaults",
]);

/**
 * A read with no answer by then ends with `timeout` (the popup offers Open Cléon and Retry).
 * Longer than the worker's own patience for a passive opening (a retry after 1 s, a handshake).
 */
export const READ_TIMEOUT_MS = 8000;
/** Waits before each new attempt of a read the worker did not receive. */
export const READ_RETRY_MS: readonly number[] = [80, 250, 600];

/**
 * `send` for the popup: a read that the worker did not receive (the send rejects, or resolves
 * with nothing: no listener yet) goes again after READ_RETRY_MS; a read that gets no answer within
 * READ_TIMEOUT_MS resolves `{err: "timeout"}`. Any other message goes once, as before.
 */
export function resilientSend(send: Send, timers: Timers): Send {
  return (m) => {
    if (!READ_TYPES.has(m.type)) return send(m);
    return new Promise<unknown>((resolve) => {
      let done = false;
      const finish = (v: unknown) => {
        if (done) return;
        done = true;
        timers.clearTimeout(deadline);
        resolve(v);
      };
      const deadline = timers.setTimeout(() => finish({ err: "timeout" }), READ_TIMEOUT_MS);
      const again = (n: number, last: unknown): void => {
        const wait = READ_RETRY_MS[n];
        if (wait === undefined) return finish(last);
        timers.setTimeout(() => {
          if (!done) attempt(n + 1);
        }, wait);
      };
      const attempt = (n: number): void => {
        let p: Promise<unknown>;
        try {
          p = send(m);
        } catch {
          return again(n, undefined);
        }
        p.then(
          (reply) => (reply === undefined || reply === null ? again(n, reply) : finish(reply)),
          () => again(n, undefined),
        );
      };
      attempt(0);
    });
  };
}
