// Service worker. Capture runs only after a click on the context menu entry.

import { detectSelection, type Candidate } from "./detect.js";
import { DraftStore, type Draft } from "./draft.js";
import { originOf, selectionUrl } from "./host.js";

const MENU_ID = "save-selection";

export interface Pending {
  origin: string | null;
  candidates: Candidate[];
  error?: string;
}

// Held in memory only. The service worker never writes a value to chrome.storage.
let pending: Pending | null = null;
const drafts = new DraftStore();
let keepAlive: ReturnType<typeof setInterval> | undefined;

/** The browser stops an idle service worker after 30 s. Stay awake while a draft waits (5 min at most). */
function holdDrafts(): void {
  if (keepAlive !== undefined) return;
  keepAlive = setInterval(() => {
    if (drafts.purge()) {
      void chrome.runtime.getPlatformInfo();
      return;
    }
    clearInterval(keepAlive);
    keepAlive = undefined;
  }, 20_000);
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: MENU_ID, title: "Save selection to Warden", contexts: ["selection"] });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_ID) return;
  // The origin comes from the browser, never from page content. A selection in an iframe
  // belongs to the frame URL, not to the top-level tab URL.
  const origin = originOf(selectionUrl(info, tab));
  if (!origin) {
    pending = { origin: null, candidates: [], error: "This page cannot be captured." };
  } else {
    const candidates = detectSelection(info.selectionText ?? "", new URL(origin).hostname);
    pending = { origin, candidates, error: candidates.length ? undefined : "The selection has no token." };
  }
  try {
    await chrome.action.openPopup();
  } catch {
    await chrome.action.setBadgeText({ text: "1" });
  }
});

chrome.runtime.onMessage.addListener((msg: { type?: string; origin?: string; draft?: Draft }, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  if (msg.type === "take_pending") {
    const p = pending;
    pending = null;
    void chrome.action.setBadgeText({ text: "" });
    sendResponse(p);
  } else if (msg.type === "draft_put" && msg.origin && msg.draft) {
    drafts.put(msg.origin, msg.draft);
    holdDrafts();
  } else if (msg.type === "draft_get" && msg.origin) {
    sendResponse(drafts.get(msg.origin));
  } else if (msg.type === "draft_clear" && msg.origin) {
    drafts.clear(msg.origin);
  }
  return false;
});
