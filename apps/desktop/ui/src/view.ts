/** Shared state and building blocks for the screens. */
import { append, h, replace, svg, type Child } from "./dom.js";
import type { AppState, Coffee, Kit, StampName, Summary } from "./types.js";
import { DAY } from "./types.js";
import { lockVault } from "./api.js";

export const S = {
  app: null as AppState | null,
  coffee: null as Coffee | null,
  kit: null as Kit | null,
  /** The pledge was signed on the first-run screen, before the vault exists. `init --pledge` records it. */
  firstRunPledged: false,
  /** The background service start after the vault creation. It runs while the user reads the Emergency Kit. */
  service: null as Promise<void> | null,
  inbox: 0,
  go: (_route: string): void => {},
  refresh: async (): Promise<void> => {},
};

const LOGO =
  '<svg role="img" aria-label="AIVory" width="64" height="22" viewBox="0 0 403 138"><path d="M-0,136.215l13.916,0l62.676,-111.474l62.578,111.474l13.968,0l-76.484,-136.215l-76.654,136.215Z" fill="#111213"/><path d="M200.399,136.215l11.439,0l-0.026,-136.215l-11.413,0l0,136.215Z" fill="#111213"/><path d="M325.722,111.475l-62.661,-111.436l-13.932,-0.039l76.593,136.215l76.593,-136.215l-13.917,0l-62.676,111.475Z" fill="#111213"/></svg>';
const ARROW =
  '<svg width="22" height="22" viewBox="0 0 22 22" fill="none" aria-hidden="true"><path d="M4 11 H18 M12 5 L18 11 L12 17" stroke="#111213" stroke-width="2.4"/></svg>';
const MUG =
  '<svg width="22" height="22" viewBox="0 0 22 22" fill="none" aria-hidden="true"><path d="M4 9 H16 V15 a4 4 0 0 1 -4 4 H8 a4 4 0 0 1 -4 -4 Z" stroke="#111213" stroke-width="1.8"/><path d="M16 11 h1.5 a2 2 0 0 1 0 4 H16" stroke="#111213" stroke-width="1.8"/><path d="M8 3 v3 M12 3 v3" stroke="#22C55E" stroke-width="1.8"/></svg>';

export const mug = (): Element => svg(MUG);

export function lockup(): HTMLElement {
  return h("div", { class: "lockup" }, svg(LOGO), h("span", { class: "rule" }), h("span", { class: "word" }, "WARDEN"));
}

export type NavKey = "tokens" | "inbox" | "audit" | "settings";

const ic = (d: string, extra = ""): string => `<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="#111213" stroke-width="1.4" aria-hidden="true">${d}${extra}</svg>`;
const NAV_ICON: Record<NavKey | "lock", string> = {
  tokens: ic('<circle cx="5" cy="8" r="2.8"/><path d="M7.8 8 H14 M11.5 8 V11 M14 8 V10.5"/>'),
  inbox: ic('<path d="M2 9 L4 3.5 H12 L14 9 V12.5 H2 Z M2 9 H5.5 L6.5 10.8 H9.5 L10.5 9 H14"/>'),
  audit: ic('<path d="M3 4 H13 M3 8 H13 M3 12 H9.5"/>'),
  settings: ic('<path d="M2 5 H14 M2 11 H14"/><circle cx="6" cy="5" r="1.9" fill="#DCDDDD"/><circle cx="10.5" cy="11" r="1.9" fill="#DCDDDD"/>'),
  lock: ic('<rect x="3.5" y="7" width="9" height="6.5"/><path d="M5.5 7 V5.2 a2.5 2.5 0 0 1 5 0 V7"/>'),
};
const SEARCH_ICON = '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="#54575B" stroke-width="1.4" aria-hidden="true"><circle cx="7" cy="7" r="4"/><path d="M10 10 L13.5 13.5"/></svg>';
const PLUS_ICON = '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="#F2F2F1" stroke-width="1.8" aria-hidden="true"><path d="M8 3 V13 M3 8 H13"/></svg>';
const DOTS_ICON = '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="3.5" cy="8" r="1.1" fill="#111213"/><circle cx="8" cy="8" r="1.1" fill="#111213"/><circle cx="12.5" cy="8" r="1.1" fill="#111213"/></svg>';

/** The left sidebar: logo, the four screens, the device and the lock. */
export function sidebar(active: NavKey | null): HTMLElement {
  const link = (key: NavKey, label: string, extra?: Child) =>
    h("a", { href: `#${key}`, class: `nv${active === key ? " on" : ""}`, "aria-current": active === key ? "page" : null }, svg(NAV_ICON[key]), h("span", {}, label), extra);
  const locked = !!S.app?.status?.locked;
  const device = S.app?.computer_name ?? (S.app?.status ? S.app.status.device_id.slice(-8).toUpperCase() : "");
  return h(
    "nav",
    { class: "sb", "aria-label": "Main" },
    h("div", { class: "brand" }, svg(LOGO.replace('width="64" height="22"', 'width="35" height="12"')), h("span", { class: "rule" }), h("span", { class: "word" }, "WARDEN")),
    link("tokens", "Tokens"),
    link("inbox", "Inbox", S.inbox > 0 ? h("span", { class: "badge" }, S.inbox) : null),
    link("audit", "Audit"),
    link("settings", "Settings"),
    h("span", { class: "grow" }),
    h("div", { class: "me" }, h("span", { class: "dev" }, device.toUpperCase()), h("span", { class: `st ${locked ? "reminder" : "healthy"}` }, h("span", { class: "d" }), locked ? "Locked" : "Unlocked")),
    h("div", { class: "hr" }),
    locked
      ? null
      : h("button", { class: "nv", type: "button", onclick: async () => {
          try {
            await lockVault();
            await S.refresh();
            S.go("unlock");
          } catch (e) {
            toast("bad", "NOT LOCKED", errText(e));
          }
        } }, svg(NAV_ICON.lock), h("span", {}, "Lock")),
  );
}

/** Draw the app shell: sidebar, list pane (292 px) and detail pane. A null list gives one wide pane. */
export function frame(root: HTMLElement, active: NavKey, list: Node | null, ...detail: Child[]): void {
  replace(
    root,
    sidebar(active),
    list,
    h("main", { class: `dp${list ? "" : " wide"}`, "aria-label": "Detail" }, ...detail),
  );
}

/** The search field with the Ctrl+K hint, and an optional add button. */
export function listHead(placeholder: string, value: string, oninput: (v: string) => void, add?: { label: string; go: () => void }): HTMLElement {
  const q = h("input", { id: "q", type: "text", placeholder, value, spellcheck: false, autocomplete: "off", "aria-label": placeholder, oninput: () => oninput(q.value) });
  return h(
    "div",
    { class: "lh" },
    h("label", { class: "search" }, svg(SEARCH_ICON), q, h("span", { class: "kbd" }, "Ctrl+K")),
    add ? h("button", { class: "add", type: "button", "aria-label": add.label, title: add.label, onclick: add.go }, svg(PLUS_ICON)) : null,
  );
}

/** A list pane with a count line and a list. */
export function listPane(label: string, head: Node | null, count: Child[], body: Node): HTMLElement {
  return h("section", { class: "lp", "aria-label": label }, head, h("div", { class: "cnt-line" }, ...count), body);
}

/** One section header of the detail pane: label left, small text right. */
export function sec(title: string, right: Child = ""): HTMLElement {
  return h("div", { class: "sec" }, h("span", {}, title), h("span", { class: "r" }, right));
}

/** The status: an 8 px dot and a plain word, no box. */
export function stat(name: StampName): HTMLElement {
  const word = name === "REMINDER" ? "Manual" : name.charAt(0) + name.slice(1).toLowerCase();
  return h("span", { class: `st ${name.toLowerCase()}` }, h("span", { class: "d" }), word);
}

/** The "..." button and its menu. The menu stays open while it is open (data-keep-open). */
export function moreMenu(...items: Child[]): HTMLElement {
  const menu = h("div", { class: "menu", hidden: true }, ...items);
  const b = h("button", { class: "ibtn", type: "button", "aria-label": "More actions", "aria-expanded": "false", onclick: () => {
    menu.hidden = !menu.hidden;
    b.setAttribute("aria-expanded", String(!menu.hidden));
    if (menu.hidden) menu.removeAttribute("data-keep-open"); else menu.setAttribute("data-keep-open", "");
  } }, svg(DOTS_ICON));
  return h("span", { class: "more" }, b, menu);
}

/** A switch with a label. The label is the click target. */
export function switchLine(label: string, on: boolean, change: (v: boolean) => void, sub?: string | null): HTMLElement {
  const b = h("button", { class: "sw", type: "button", role: "switch", "aria-checked": String(on), onclick: () => {
    const v = b.getAttribute("aria-checked") !== "true";
    b.setAttribute("aria-checked", String(v));
    change(v);
  } }, h("span", { class: "kn" }));
  return h("label", { class: "line" }, h("span", { class: "tx" }, label, sub ? h("span", { class: "sub" }, sub) : null), b);
}

export function simpleBar(right: Child): HTMLElement {
  return h("header", { class: "topbar" }, lockup(), right);
}

/** The black button with the green arrow square. */
export function cta(label: string, onclick: (e: Event) => void, opts: { disabled?: boolean; large?: boolean; type?: string } = {}): HTMLButtonElement {
  return h(
    "button",
    { class: `cta${opts.large ? " lg" : ""}`, type: opts.type ?? "button", disabled: opts.disabled, onclick },
    h("span", { class: "t" }, label),
    h("span", { class: "a" }, svg(ARROW)),
  );
}

export function btn(label: string, onclick: (e: Event) => void, cls = ""): HTMLButtonElement {
  return h("button", { class: `btn ${cls}`.trim(), type: "button", onclick }, label);
}

export function field(label: string, input: HTMLElement, cls = ""): HTMLLabelElement {
  return h("label", { class: `field ${cls}`.trim() }, label, input);
}

export function eyebrow(...kids: Child[]): HTMLElement {
  return h("span", { class: "eyebrow" }, ...kids);
}

export function toast(kind: "ok" | "bad", title: string, message: string): void {
  const box = document.getElementById("notices");
  if (!box) return;
  const el: HTMLElement = h(
    "div",
    { class: `note${kind === "bad" ? " bad" : ""}`, role: kind === "bad" ? "alert" : "status" },
    h("span", { class: "st" }),
    h("div", { class: "bd" }, h("span", { class: "k" }, title), h("span", { class: "m" }, message)),
    // An error stays until the user closes it. A success message leaves by itself.
    kind === "bad" ? h("button", { class: "x", type: "button", "aria-label": "Close message", onclick: () => el.remove() }, "×") : null,
  );
  append(box, [el]);
  if (kind === "ok") setTimeout(() => el.remove(), 6000);
}

/** The error state of a screen: the plain cause and a button that loads the screen again. */
export function errorScreen(root: HTMLElement, message: string, retry: () => void): void {
  root.className = "app poster";
  replace(
    root,
    simpleBar(null),
    h(
      "div",
      { class: "center" },
      eyebrow("NOT LOADED"),
      h("h1", { class: "disp", tabindex: -1 }, "This screen did not load"),
      h("p", { class: "lead" }, message || "Something went wrong."),
      h("div", { class: "bar" }),
      btn("Try again", retry, "solid"),
    ),
  );
}

export function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// ----------------------------------------------------------------- formatting

export function shortId(id: string): string {
  return `AIVW-${id.slice(-4).toUpperCase()}`;
}

export function relTime(iso: string | null, nowMs = Date.now()): string {
  if (!iso) return "no end date";
  const d = new Date(iso).getTime() - nowMs;
  const past = d < 0;
  const s = Math.abs(d) / 1000;
  if (!past && s < 60) return "now";
  const n = s < 3600 ? [Math.round(s / 60), "min"] : s < 2 * DAY ? [Math.round(s / 3600), "h"] : [Math.round(s / DAY), "days"];
  return past ? `${n[0]} ${n[1]} ago` : `in ${n[0]} ${n[1]}`;
}

export function fmtDate(iso: string | null): string {
  if (!iso) return "-";
  return new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}

export function fmtDateTime(iso: string): string {
  const d = new Date(iso);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function days(sec: number): string {
  return `${Math.round(sec / DAY)} days`;
}

export const PROVIDERS: { kind: string; label: string; hint: string }[] = [
  { kind: "git_lab", label: "GitLab", hint: "gitlab" },
  { kind: "aws_iam", label: "AWS IAM", hint: "aws" },
  { kind: "cloudflare", label: "Cloudflare", hint: "cloudflare" },
  { kind: "open_ai", label: "OpenAI", hint: "openai" },
  { kind: "command", label: "Command (script)", hint: "command" },
  { kind: "manual", label: "Manual (reminder only)", hint: "manual" },
];

export const providerLabel = (kind: string): string => PROVIDERS.find((p) => p.kind === kind)?.label ?? kind;

/** The stamp of a token. The daemon reports the status. */
export function stampOf(s: Summary): { name: StampName } {
  return { name: s.status.toUpperCase() as StampName };
}

export function slugify(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "token";
}
