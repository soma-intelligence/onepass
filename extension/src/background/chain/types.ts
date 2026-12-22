// The surface of the sign-in chain (spec 8.6) used by the menu and the
// overlay. `ChainRunner` (driver.ts) implements it; `idleChainDriver` starts
// nothing (tests of the pages that do not need a chain).
import type { FieldRole, FillIntent, ProviderId } from "../../shared/messages";
import type { ChainView } from "../../shared/ui";
import type { CsContext } from "../frames";

export type { ChainView };

export interface StartOptions {
  /** The provider account picked by the user (one the page offered); else the default. */
  accountId?: string;
  /** Field of the top frame the user clicked from: the progress shows there. */
  anchorRef?: string;
  /** Started by a fill plan: the roles of its main form and its intent, for `note_fill` at `done`. */
  planned?: { roles: FieldRole[]; intent: FillIntent };
  /**
   * The user clicked this very item's row there. The chain's first fill is that pick and says so
   * to the bridge (`ctx`): a login offered through an associated domain is served to a pick
   * only. Every later step is the chain's own (`ctx: "chain"`). Never set for a start the user
   * did not pick a row for (a plan, the overlay's button).
   */
  picked?: "menu";
}

export interface ChainDriver {
  /** Start a chain in the top frame of `tabId`, after a click in an extension page. */
  start(tabId: number, itemId: string, viaProvider?: ProviderId, opts?: StartOptions): Promise<void>;
  /** The user pressed "Arrêter" (reason `user`). */
  stop(tabId: number): Promise<void>;
  /**
   * What the overlay shows; null when no chain ran in this tab. `opening`:
   * for an overlay that just opened, where a chain that ended a while ago
   * gives way to the offer of the page. `documentId`: the overlay's top document; an outcome a
   * live overlay already showed there is not shown again on another document.
   */
  state(tabId: number, opening?: boolean, documentId?: string): Promise<ChainView | null>;
  /**
   * A chain shows its progress in this tab right now. Answered at once, never behind the work the
   * tab has queued: a surface that opens on a click asks this. Absent: read from `state`.
   */
  holdsPage?(tabId: number): Promise<boolean>;
  /** The user closed the overlay of this top document: not offered again there. */
  closed?(tabId: number, origin: string, documentId?: string): Promise<void>;
  /**
   * The providers shown by top document `documentId` when it is a
   * provider-only page (spec E1), else null: the overlay lists only the
   * logins linked to one of them.
   */
  providerOnly?(tabId: number, documentId?: string): Promise<ProviderId[] | null>;
  /**
   * The providers whose sign-in buttons top document `documentId` shows, with or without a
   * sign-in form beside them (empty: none, or another document by now).
   */
  providersShown?(tabId: number, documentId?: string): Promise<ProviderId[]>;
  /**
   * The frame a sign-in would act in, in `tabId` (spec C1): the top frame, or the child frame of
   * exactly its origin that holds the sign-in form. Null: no page to act on.
   */
  acting?(tabId: number): Promise<CsContext | null>;
}

/** No chain support: start and stop do nothing, no state. */
export const idleChainDriver: ChainDriver = {
  start: async () => undefined,
  stop: async () => undefined,
  state: async () => null,
};
