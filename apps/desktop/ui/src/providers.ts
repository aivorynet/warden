/** Provider catalog in the app: the store, labels, and the provider picker of the add form. */
import { h } from "./dom.js";
import { focusId } from "./place.js";
import { BUNDLED_CATALOG } from "./catalog.gen.js";
import type { Catalog, CatalogEntry, CatalogLevel } from "./types.js";

let current: Catalog = BUNDLED_CATALOG;

/** The catalog that the app uses. The backend gives the newest one at start. */
export const catalog = (): Catalog => current;
export function setCatalog(c: Catalog): void {
  if (c && Array.isArray(c.providers) && c.providers.length > 0) current = c;
}

/** The entry for a catalog id. Without an id, the first built-in entry of the provider kind. */
const KIND_ID: Record<string, string> = { git_lab: "gitlab", aws_iam: "aws", cloudflare: "cloudflare", open_ai: "openai", command: "command", manual: "manual", http: "manual" };

export function entryOf(id: string | null | undefined, kind?: string): CatalogEntry | undefined {
  const find = (x: string) => current.providers.find((p) => p.id === x);
  return (id ? find(id) : undefined) ?? (kind ? find(KIND_ID[kind] ?? "") : undefined);
}

/** Display name of a provider. */
export function providerLabel(id: string | null | undefined, kind?: string): string {
  return entryOf(id, kind)?.label ?? id ?? kind ?? "";
}

export const LEVEL_WORD: Record<CatalogLevel, string> = { rotates: "rotates", checks: "checks", reminder: "reminder" };
export const LEVEL_TEXT: Record<CatalogLevel, string> = {
  rotates: "Warden makes new tokens and revokes the old ones.",
  checks: "Warden checks that the token works and reminds you before the end date. The provider has no API that makes tokens.",
  reminder: "Warden keeps the token and reminds you before the end date.",
};

const GROUPS: [string, string][] = [["cloud", "CLOUD"], ["code", "CODE"], ["ai", "AI"], ["other", "OTHER"]];

/**
 * The provider picker: a search field and a list grouped by kind of service. Each row shows
 * what Warden can do. Arrow keys move the choice.
 */
export function providerPicker(selected: string, pick: (id: string) => void): HTMLElement {
  let q = "";
  const list = h("div", { class: "pv", role: "radiogroup", "aria-label": "Provider" });
  const shown = (): CatalogEntry[] =>
    current.providers.filter((p) => !q || p.label.toLowerCase().includes(q) || p.id.includes(q) || p.hosts.some((x) => x.includes(q)));
  const draw = () => {
    const items = shown();
    const rows: HTMLElement[] = [];
    for (const [g, title] of GROUPS) {
      const inGroup = items.filter((p) => p.group === g);
      if (inGroup.length === 0) continue;
      rows.push(h("div", { class: "pv-g" }, title));
      rows.push(h("div", { class: "pv-cols" }, ...inGroup.map((p) => {
        const on = p.id === selected;
        return h("button", {
          type: "button", role: "radio", class: `pv-r${on ? " on" : ""}`, "aria-checked": on, tabindex: on ? 0 : -1, "data-id": `prov-${p.id}`,
          onclick: () => choose(p.id),
          onkeydown: (e: KeyboardEvent) => {
            const d = e.key === "ArrowDown" || e.key === "ArrowRight" ? 1 : e.key === "ArrowUp" || e.key === "ArrowLeft" ? -1 : 0;
            if (!d) return;
            e.preventDefault();
            const i = items.findIndex((x) => x.id === p.id);
            const nx = items[(i + d + items.length) % items.length];
            if (nx) choose(nx.id);
          },
        }, h("span", { class: "nm" }, p.label), h("span", { class: `lv ${p.level}` }, LEVEL_WORD[p.level]));
      })));
    }
    if (rows.length === 0) rows.push(h("p", { class: "pv-none" }, "No provider has this name. Pick “Other site” for a reminder."));
    list.replaceChildren(...rows);
  };
  const choose = (id: string) => {
    selected = id;
    pick(id);
    draw();
    focusId(`prov-${id}`);
  };
  const search = h("input", {
    type: "text", class: "pv-q", placeholder: "Search providers", spellcheck: false, autocomplete: "off", "aria-label": "Search providers",
    oninput: () => { q = search.value.trim().toLowerCase(); draw(); },
  });
  draw();
  return h("div", { class: "pv-wrap" }, search, list);
}

/** One line under the picker: what Warden does, where the token goes, and the token page. */
export function providerFacts(e: CatalogEntry | undefined, open: (url: string) => void): HTMLElement | null {
  if (!e) return null;
  return h("div", { class: "pv-facts" },
    h("p", {}, h("span", { class: `lv ${e.level}` }, LEVEL_WORD[e.level]), " ", LEVEL_TEXT[e.level]),
    e.note ? h("p", { class: "b" }, e.note) : null,
    e.sends_to.length ? h("p", { class: "b" }, "The token goes only to ", h("span", { class: "mono" }, e.sends_to.join(", ")), ".") : null,
    e.token_page ? h("p", { class: "b" }, h("button", { type: "button", class: "link", onclick: () => open(e.token_page!) }, "Open the token page")) : null);
}

/** The provider reference for a new item: the catalog id plus the typed config values. */
export function providerRef(e: CatalogEntry, values: Record<string, string>, extra: Record<string, unknown> = {}): { kind: string; config: Record<string, unknown> } {
  const config: Record<string, unknown> = { ...extra, catalog: e.id };
  for (const f of e.fields) {
    const v = (values[f.key] ?? "").trim();
    if (v) config[f.key] = v;
  }
  return { kind: e.kind, config };
}
