/** The tray popup (360 x 440). It shows what needs the user and what is due soon. */
import { h, replace, svg } from "./dom.js";
import { appState, call, isTauri, listen, lockVault } from "./api.js";
import type { Summary } from "./types.js";

const LOGO = `<svg role="img" aria-label="AIVory" width="35" height="12" viewBox="0 0 403 138"><path d="M-0,136.215l13.916,0l62.676,-111.474l62.578,111.474l13.968,0l-76.484,-136.215l-76.654,136.215Z"/><path d="M200.399,136.215l11.439,0l-0.026,-136.215l-11.413,0l0,136.215Z"/><path d="M325.722,111.475l-62.661,-111.436l-13.932,-0.039l76.593,136.215l76.593,-136.215l-13.917,0l-62.676,111.475Z"/></svg>`;
const LOCK = `<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><rect x="3.5" y="7" width="9" height="6.5"/><path d="M5.5 7 V5.2 a2.5 2.5 0 0 1 5 0 V7"/></svg>`;

/** Height budget in px for the two lists: 440 minus frame, header, footer and summary. */
const BUDGET = 252;
const HEAD = 30;
const ROW_NEEDS = 52;
const ROW_DUE = 36;

function rel(iso: string): string {
  const d = new Date(iso).getTime() - Date.now();
  const s = Math.abs(d) / 1000;
  if (d < 0) return "now";
  if (s < 60) return "now";
  if (s < 3600) return `in ${Math.round(s / 60)} min`;
  if (s < 172800) return `in ${Math.round(s / 3600)} h`;
  return `in ${Math.round(s / 86400)} days`;
}

const shortDate = (iso: string): string => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short" });

function head(label: string, count: string, cls = ""): HTMLElement {
  return h("div", { class: `tr-head ${cls}` }, h("span", null, label), h("span", { class: "n" }, count));
}

function needsRow(s: Summary, action: HTMLButtonElement): HTMLElement {
  const failed = s.status === "failed";
  const msg = failed
    ? (s.last_error ?? "The last rotation failed.")
    : s.expires_at ? `Manual token. Renew it by ${shortDate(s.expires_at)}.` : "Manual token. Renew it.";
  return h("div", { class: "tr-row needs" },
    h("span", { class: `dot ${failed ? "rust" : "grey"}` }),
    h("span", { class: "txt" }, h("span", { class: "nm" }, s.name), h("span", { class: "sub", title: msg }, msg)),
    action);
}

/** Draw the popup into `root`. It redraws when the window shows and when the state changes. */
export async function tray(root: HTMLElement): Promise<void> {
  document.body.classList.add("tray");
  let busy = false;
  const openMain = (route?: string): void => {
    if (isTauri) void window.__TAURI__!.core.invoke("show_main", { route: route ?? null }).catch(() => undefined);
  };

  async function draw(): Promise<void> {
    if (busy) return;
    let locked = false;
    let items: Summary[] = [];
    let down = false;
    try {
      const st = await appState();
      locked = st.status?.locked ?? false;
      down = !st.daemon_up;
      if (st.daemon_up && !locked) items = (await call<{ items: Summary[] }>({ type: "list_items" })).items;
    } catch {
      down = true;
    }

    const needs = items.filter((s) => s.status === "failed" || s.status === "reminder");
    const week = Date.now() + 7 * 86400_000;
    const dueAll = items
      .filter((s) => !needs.includes(s) && s.next_rotation)
      .sort((a, b) => new Date(a.next_rotation!).getTime() - new Date(b.next_rotation!).getTime());
    const shownNeeds = needs.slice(0, 3);
    let room = BUDGET - (shownNeeds.length ? HEAD + shownNeeds.length * ROW_NEEDS : 0) - (dueAll.length ? HEAD : 0);
    const dueN = Math.max(0, Math.min(dueAll.length, Math.floor(room / ROW_DUE), 4));
    const shownDue = dueAll.slice(0, dueN);
    const thisWeek = dueAll.filter((s) => new Date(s.next_rotation!).getTime() <= week).length;

    const kids: (Node | null)[] = [];
    if (shownNeeds.length) {
      kids.push(head("NEEDS YOU", String(needs.length), "rust"));
      for (const s of shownNeeds) {
        const act = h("button", { type: "button", class: "tr-btn sm" }, s.status === "failed" ? "Retry" : "Open") as HTMLButtonElement;
        act.addEventListener("click", async () => {
          if (s.status !== "failed") return openMain(`detail/${s.id}`);
          busy = true;
          act.disabled = true;
          act.textContent = "Retrying";
          try { await call({ type: "rotate_now", item: s.id }); } catch { /* the list shows the error */ }
          busy = false;
          await draw();
        });
        kids.push(needsRow(s, act));
      }
    }
    if (shownDue.length) {
      kids.push(head("DUE SOON", `${thisWeek} THIS WEEK`));
      for (const s of shownDue) {
        const due = new Date(s.next_rotation!).getTime() <= Date.now();
        kids.push(h("div", { class: "tr-row due" },
          h("span", { class: `dot ${due ? "ink" : "green"}` }), h("span", { class: "grow" }, s.name),
          h("span", { class: "when" }, rel(s.next_rotation!))));
      }
    }
    let summary = "";
    if (down) summary = "The background service does not run.";
    else if (locked) summary = "The vault is locked.";
    else if (!items.length) summary = "No tokens yet.";
    else summary = `${items.length} ${items.length === 1 ? "token" : "tokens"}.${dueAll[0] ? ` Next rotation ${rel(dueAll[0].next_rotation!)}.` : ""}`;

    const lockBtn = h("button", { type: "button", role: "menuitem", class: "tr-btn lock" }, svg(LOCK), "Lock") as HTMLButtonElement;
    lockBtn.disabled = locked || down;
    lockBtn.addEventListener("click", async () => {
      lockBtn.disabled = true;
      try { await lockVault(); } catch { /* the state shows the result */ }
      await draw();
    });
    const openBtn = h("button", { type: "button", role: "menuitem", class: "tr-btn solid" }, locked ? "Unlock Warden" : "Open Warden");
    openBtn.addEventListener("click", () => openMain());

    replace(root,
      h("div", { class: "tr", role: "menu", "aria-label": "Warden tray popup" },
        h("div", { class: "tr-top" }, svg(LOGO), h("span", { class: "bar" }), h("span", { class: "word" }, "WARDEN"),
          h("span", { class: "state" }, h("span", { class: `dot ${locked || down ? "grey" : "green"}` }), down ? "Offline" : locked ? "Locked" : "Unlocked")),
        ...kids,
        h("div", { class: "tr-sum" }, summary),
        h("span", { class: "grow" }),
        h("div", { class: "tr-foot" }, openBtn, lockBtn)));
  }

  await draw();
  await listen("tray-shown", () => void draw());
  await listen("state-changed", () => void draw());
}
