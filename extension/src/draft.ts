// The form while the popup is closed. A click on the page closes the popup, and a type with more
// fields needs several copies from the page. Memory of the service worker only, for a short time.

import type { Candidate } from "./detect.js";

/** Time after the last change until the service worker forgets a draft. */
export const DRAFT_TTL_MS = 5 * 60_000;

/** The content of the form. */
export interface Draft {
  type: string;
  /** The value found on the page, or `null` when the user types it. */
  current: Candidate | null;
  parts: string[];
  name: string;
  autoName: string;
  expires: string;
  /** Typed field values, by "<type>.<key>". */
  edited: [string, string][];
}

/** One draft per page origin. An origin never gets the draft of another one. */
export class DraftStore {
  private readonly drafts = new Map<string, { draft: Draft; until: number }>();

  put(origin: string, draft: Draft, now = Date.now()): void {
    this.drafts.set(origin, { draft, until: now + DRAFT_TTL_MS });
  }

  get(origin: string, now = Date.now()): Draft | null {
    this.purge(now);
    return this.drafts.get(origin)?.draft ?? null;
  }

  clear(origin: string): void {
    this.drafts.delete(origin);
  }

  /** Drop the old drafts. Return true while one is left. */
  purge(now = Date.now()): boolean {
    for (const [o, d] of this.drafts) if (d.until <= now) this.drafts.delete(o);
    return this.drafts.size > 0;
  }
}
