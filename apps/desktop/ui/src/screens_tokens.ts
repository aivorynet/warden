/** Token list with detail, audit and inbox. The list is the left pane, the selected item the right pane. */
import { h, replace, type Child } from "./dom.js";
import { call, openUrl } from "./api.js";
import { inlineConfirm, placePicker } from "./place.js";
import { offerReview } from "./review.js";
import {
  S, btn, days, errText, fmtDate, fmtDateTime, frame, listHead, listPane, moreMenu, relTime, sec, shortId, slugify, stampOf, stat, switchLine, toast,
} from "./view.js";
import { catalog, entryOf, providerLabel, providerRef } from "./providers.js";
import type { Audit, InboxEntry, Item, Policy, Sink, Summary } from "./types.js";
import { DAY } from "./types.js";

const EXTENSION_URL = "https://chromewebstore.google.com/detail/cdmagnhjmcoacgpdhhpncannfgikcfob";
const kindOf = (s: Summary): string => (s.provider === "manual" ? "manual" : s.kind.type === "admin" ? "admin" : "derived");
const hhmm = (iso: string): string => new Date(iso).toTimeString().slice(0, 5);
let tokenQuery = "";
let inboxQuery = "";

/** Start a rotation by hand. Used by the "Retry now" button on a failed token. */
function retryBtn(id: string, name: string, done: () => Promise<void>): HTMLButtonElement {
  const b = btn("Retry now", async () => {
    b.disabled = true;
    try {
      await call({ type: "rotate_now", item: id });
      toast("ok", "ROTATED", `${name}: the new value is written.`);
    } catch (e) {
      toast("bad", "ROTATION FAILED", `${name}: ${errText(e)}`);
    }
    await done();
  }, "solid");
  return b;
}

function nextText(s: Summary, st: string): string {
  if (st === "ROTATING") return "now";
  if (st === "FAILED") return s.next_retry ? `retry ${hhmm(s.next_retry)}` : "retry later";
  if (s.provider === "manual") return s.expires_at ? `renew by ${new Date(s.expires_at).toLocaleDateString("en-GB", { day: "numeric", month: "short" })}` : "no end date";
  return s.next_rotation ? relTime(s.next_rotation) : "manual";
}

/** Tokens screen: list pane and the detail of the selected token. `sel` is the id in the URL hash. */
export async function tokens(root: HTMLElement, sel?: string): Promise<void> {
  const items = (await call<{ items: Summary[] }>({ type: "list_items" })).items;
  const cur = items.find((s) => s.id === sel) ?? items[0];
  const failed = items.filter((s) => s.status === "failed").length;
  const ul = h("ul", { class: "rl", "aria-label": "Tokens" });
  const drawRows = () => {
    const q = tokenQuery.trim().toLowerCase();
    const shown = items.filter((s) => !q || s.name.toLowerCase().includes(q) || providerLabel(s.catalog, s.provider).toLowerCase().includes(q) || s.provider.includes(q));
    replace(
      ul,
      ...shown.map((s) => {
        const st = stampOf(s).name;
        return h("li", {}, h("a", { class: "it", href: `#detail/${s.id}`, "aria-current": s.id === cur?.id ? "true" : null },
          h("span", { class: "main" }, h("span", { class: "nm" }, s.name), h("span", { class: "sb2" }, s.status === "reminder" ? `${providerLabel(s.catalog, s.provider)} \u00B7 reminder` : `${providerLabel(s.catalog, s.provider)} \u00B7 ${kindOf(s)}`)),
          h("span", { class: "rt" }, stat(st), h("span", { class: "mn" }, nextText(s, st)))));
      }),
      shown.length === 0 && items.length > 0 ? h("li", { class: "none" }, "No token matches.") : null,
    );
  };
  drawRows();
  const list = listPane("Tokens", listHead("Search tokens", tokenQuery, (v) => { tokenQuery = v; drawRows(); }, { label: "Add a token", go: () => S.go("wizard") }),
    [h("span", {}, `${items.length} TOKENS`), failed > 0 ? h("span", { class: "bad" }, `${failed} FAILED`) : null],
    items.length === 0 ? h("p", { class: "note-l" }, "Each token shows here with its status and its next rotation.") : ul);
  if (!cur) {
    frame(root, "tokens", list, h("div", { class: "empty-state" },
      h("span", { class: "k" }, `VAULT \u00B7 ${(S.app?.computer_name ?? "THIS DEVICE").toUpperCase()}`),
      h("h1", { class: "t", tabindex: -1 }, "No tokens yet"),
      h("p", {}, "Warden rotates each token on schedule and writes the new value to every place that uses it."),
      h("p", { class: "extra" }, "The browser extension sends tokens it finds to the Inbox. You confirm each one there. ",
        h("a", { href: EXTENSION_URL, onclick: (e: Event) => { e.preventDefault(); void openUrl(EXTENSION_URL); } }, "Get the browser extension"))));
    return;
  }
  const detailNodes = await detailPane(root, cur);
  frame(root, "tokens", list, ...detailNodes);
}

// ----------------------------------------------------------------- detail

const SINK_KIND: Record<string, string> = { dotenv: ".ENV", json: "JSON", toml: "TOML", yaml: "YAML", ssh: "SSH", env_var: "ENV", regex: "REGEX" };

export function sinkView(s: Sink): { kind: string; main: string; sub: string } {
  const kp = (v: unknown) => (Array.isArray(v) ? v.join(".") : String(v ?? ""));
  const fmt = s["format"] as Record<string, unknown> | undefined;
  switch (s.type) {
    case "dotenv": return { kind: ".ENV", main: String(s["key"]), sub: String(s["path"]) };
    case "json": return { kind: "JSON", main: String(s["pointer"]), sub: String(s["path"]) };
    case "toml": case "yaml": return { kind: SINK_KIND[s.type] ?? s.type, main: kp(s["key_path"]), sub: String(s["path"]) };
    case "ssh": return { kind: "SSH", main: kp(fmt?.["key_path"] ?? fmt?.["key"] ?? fmt?.["pointer"] ?? "value"), sub: `${s["user"]}@${s["host"]}:${s["remote_path"]}` };
    case "env_var": return { kind: "ENV", main: String(s["name"]), sub: "user environment variable" };
    default: return { kind: SINK_KIND[s.type] ?? s.type.toUpperCase(), main: String(s["pattern"] ?? ""), sub: String(s["path"] ?? "") };
  }
}

export function opts(values: number[], current: number | null, withDefault: string | null): [string, string][] {
  const set = [...new Set([...values, ...(current !== null ? [current] : [])])].sort((a, b) => a - b);
  const o: [string, string][] = set.map((d) => [String(d), `${d} days`]);
  return withDefault ? [["", withDefault], ...o] : o;
}

async function detailPane(root: HTMLElement, sum: Summary): Promise<Child[]> {
  const id = sum.id;
  const it = await call<Item & { type: string }>({ type: "get_item", item: id });
  const settings = await call({ type: "get_settings" });
  const hist = (await call<{ audit: Audit[] }>({ type: "audit_list", item: id, limit: 20 })).audit.slice().reverse();
  const names = new Map((await call<{ items: Summary[] }>({ type: "list_items" })).items.map((s) => [s.id, s.name]));
  const st = stampOf(sum).name;
  const again = () => tokens(root, id);
  const p: Policy = { ...it.policy };
  const nextEl = h("span", { class: "v" }, sum.next_rotation ? relTime(sum.next_rotation) : "manual");
  const nextSub = h("span", { class: "s" }, sum.next_rotation ? `${fmtDate(sum.next_rotation)}, ${hhmm(sum.next_rotation)}` : "Auto-rotate is off.");
  const save = async () => {
    try {
      await call({ type: "update_policy", item: id, policy: p });
      toast("ok", "POLICY SAVED", `${it.name}: the new policy is active.`);
      const fresh = (await call<{ items: Summary[] }>({ type: "list_items" })).items.find((s) => s.id === id);
      nextEl.textContent = fresh?.next_rotation ? relTime(fresh.next_rotation) : "manual";
      nextSub.textContent = fresh?.next_rotation ? fmtDate(fresh.next_rotation) : "Auto-rotate is off.";
    } catch (e) {
      toast("bad", "POLICY NOT SAVED", errText(e));
    }
  };
  const parent = it.kind.type === "derived" ? names.get((it.kind as { parent: string }).parent) : null;
  const defDays = Math.round((settings["default_interval"] as number) / DAY);

  // Add a place: an inline form. It blocks the auto redraw while it is open.
  const picker = placePicker();
  const form = h("div", { class: "addform", hidden: true },
    picker.el,
    h("div", { class: "btnrow" },
      btn("Add this place", async () => {
        const sink = picker.read();
        if (typeof sink === "string") return void toast("bad", "NOT ADDED", sink);
        try {
          await call({ type: "update_item", item: id, sinks: [...it.sinks, sink] });
          toast("ok", "PLACE ADDED", `${it.name}: the next rotation writes to it.`);
          await again();
        } catch (e) {
          toast("bad", "NOT ADDED", errText(e));
        }
      }, "solid"),
      btn("Cancel", () => setForm(false))));
  const toggle = h("button", { class: "link", type: "button", "aria-expanded": "false", onclick: () => setForm(form.hidden) }, "+ Add a place");
  const setForm = (open: boolean) => {
    form.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
    if (open) form.setAttribute("data-keep-open", ""); else form.removeAttribute("data-keep-open");
  };
  const rotate = btn("Rotate now", async () => {
    rotate.disabled = true;
    try {
      await call({ type: "rotate_now", item: id });
      toast("ok", "ROTATED", `${it.name}: the new value is written.`);
      void offerReview();
    } catch (e) {
      toast("bad", "ROTATION FAILED", `${it.name}: ${errText(e)}`);
    }
    await again();
  });
  const sel = (options: [string, string][], value: string, label: string, onchange: (v: string) => void): HTMLSelectElement => {
    const el = h("select", { "aria-label": label, onchange: () => onchange(el.value) });
    for (const [v, text] of options) el.append(h("option", { value: v, selected: v === value }, text));
    return el;
  };
  const site = it.tags.find((t) => t.startsWith("site:"))?.slice(5) ?? null;
  const fact = (k: string, ...v: (Node | string)[]) => h("div", { class: "fact" }, h("span", { class: "k" }, k), ...v);
  const txt = (cls: string, t: string) => h("span", { class: cls }, t);
  const nextFact = st === "FAILED"
    ? fact("NEXT RETRY", txt("v", sum.next_retry ? `${hhmm(sum.next_retry)}` : "later"), txt("s", sum.next_retry ? fmtDate(sum.next_retry) : "Warden retries by itself."))
    : fact("NEXT ROTATION", nextEl, nextSub);
  return [
    h("div", { class: "top" },
      h("span", { class: "crumb" }, `${shortId(id)} \u00B7 ${providerLabel(it.provider.config["catalog"] as string | undefined, it.provider.kind).toUpperCase()} \u00B7 ${it.kind.type === "admin" ? "ADMIN" : "DERIVED"}`),
      st === "FAILED" ? null : rotate,
      moreMenu(inlineConfirm("Delete token", `Really delete ${it.name}? This cannot be undone.`, async () => { try { await call({ type: "delete_item", item: id }); S.go("tokens"); } catch (e) { toast("bad", "NOT DELETED", errText(e)); } }))),
    h("div", { class: "titlerow" }, h("h1", { class: "t", tabindex: -1 }, it.name), stat(st)),
    h("p", { class: "lede" }, parent ? `Derived from ${parent}. ` : "", ...(it.provider_token_id ? ["Token ID ", h("span", { class: "mono" }, it.provider_token_id), "."] : [])),
    st === "FAILED"
      ? h("div", { class: "cause", role: "alert" },
          h("span", { class: "h" }, "The last rotation failed"),
          h("span", {}, sum.last_error ?? "The new token is safe in the vault."),
          sum.next_retry ? h("span", { class: "hint" }, `Warden also retries at ${hhmm(sum.next_retry)}.`) : null,
          h("span", { class: "acts" }, retryBtn(id, it.name, again), h("a", { href: "#audit" }, "Open the audit log")))
      : null,
    h("div", { class: "facts" }, nextFact, fact("LAST ROTATED", txt("v", it.rotated_at ? fmtDate(it.rotated_at) : "never"), txt("s", `${relTime(it.rotated_at)}`.replace("no end date", ""))), fact("END DATE", txt("v", it.expires_at ? fmtDate(it.expires_at) : "none"), txt("s", it.expires_at ? relTime(it.expires_at) : ""))),
    site ? h("div", { class: "line" }, h("span", { class: "tx" }, "Site"),
      h("a", { class: "mono", href: `https://${site}`, onclick: (e: Event) => { e.preventDefault(); void openUrl(`https://${site}`); } }, site)) : null,
    sec("PLACES", String(it.sinks.length)),
    ...(it.sinks.length === 0 ? [h("p", { class: "hint pad" }, "No places yet. Warden writes each new value to a place.")] : []),
    ...it.sinks.map((s, i) => {
      const v = sinkView(s);
      const r = it.sink_status?.[i];
      const st = r?.last_error
        ? h("span", { class: "st failed", title: r.last_error }, h("span", { class: "d" }), "Failed", h("span", { class: "when" }, r.last_written_at ? `last ok ${fmtDate(r.last_written_at)}` : ""))
        : r?.last_written_at
          ? h("span", { class: "st" }, h("span", { class: "d" }), "Written", h("span", { class: "when" }, fmtDate(r.last_written_at)))
          : null;
      return h("div", { class: "pl" }, h("span", { class: "kind" }, v.kind), h("span", { class: "grow" }, h("span", { class: "a" }, v.sub), h("span", { class: "b" }, v.main)), st,
        inlineConfirm("Remove", "Remove this place?", async () => {
          try {
            await call({ type: "update_item", item: id, sinks: it.sinks.filter((_, j) => j !== i) });
            toast("ok", "PLACE REMOVED", `${it.name}: the next rotation skips it.`);
            await again();
          } catch (e) {
            toast("bad", "NOT REMOVED", errText(e));
          }
        }));
    }),
    h("div", { class: "addrow" }, toggle),
    form,
    h("div", { class: "cols" },
      h("div", { class: "col" },
        sec("ROTATION"),
        switchLine("Rotate on its own", p.auto_rotate, (v) => { p.auto_rotate = v; void save(); }),
        h("label", { class: "line" }, h("span", { class: "tx" }, "Every"), sel(opts([7, 14, 30, 90], p.interval === null ? null : Math.round(p.interval / DAY), `default (${defDays} d)`), p.interval === null ? "" : String(Math.round(p.interval / DAY)), "Every", (v) => { p.interval = v === "" ? null : Number(v) * DAY; void save(); })),
        h("label", { class: "line" }, h("span", { class: "tx" }, "Before end date"), sel(opts([3, 7, 14], Math.round(p.lead_time / DAY), null), String(Math.round(p.lead_time / DAY)), "Before end date", (v) => { p.lead_time = Number(v) * DAY; void save(); })),
        h("span", { class: "hint" }, `Old token lives ${p.grace >= DAY ? days(p.grace) : Math.max(1, Math.round(p.grace / 60)) + " min"} more.`)),
      h("div", { class: "col" },
        sec("AI TOOLS"),
        h("div", { class: "line" }, h("span", { class: "tx" }, "Hosts"), h("span", { class: "mono" }, it.mcp.allowed_hosts.join(", ") || "none")),
        h("div", { class: "line" }, h("span", { class: "tx" }, "Header"), h("span", { class: "mono" }, it.mcp.header_name)),
        h("span", { class: "hint" }, "Agents use this token through Warden. They never get the value."))),
    sec("HISTORY"),
    hist.length === 0
      ? h("p", { class: "hint pad" }, "No history yet.")
      : h("ol", { class: "hist" }, ...hist.map((a) => h("li", {}, h("span", { class: "when" }, fmtDateTime(a.at)), h("span", {}, `${a.action === "put" ? "saved" : a.action} \u00B7 ${a.detail}`)))),
  ];
}

// ----------------------------------------------------------------- audit

export async function auditScreen(root: HTMLElement): Promise<void> {
  const entries = (await call<{ audit: Audit[] }>({ type: "audit_list", item: null, limit: 200 })).audit.slice().reverse();
  frame(root, "audit", null,
    h("div", { class: "top" }, h("span", { class: "crumb" }, `AUDIT \u00B7 ${entries.length} ENTRIES`)),
    h("h1", { class: "t", tabindex: -1 }, "Audit"),
    h("p", { class: "lede" }, "Each rotation and each change, newest first."),
    sec("ENTRIES", String(entries.length)),
    entries.length === 0
      ? h("p", { class: "hint pad" }, "Nothing yet. Rotations and changes show up here. Add a token to start.")
      : h("ol", { class: "hist" }, ...entries.map((a) => h("li", {}, h("span", { class: "when" }, fmtDateTime(a.at)), h("span", {}, `${a.action === "put" ? "saved" : a.action} \u00B7 ${a.detail}`)))));
}

// ----------------------------------------------------------------- inbox

function inboxDetail(e: InboxEntry, more: number, reload: () => void): HTMLElement[] {
  // An agent wrote the hint of an `mcp:` entry, so the user picks the provider.
  const hint = e.origin.startsWith("mcp:") ? "manual" : entryOf((e.provider_hint ?? "").toLowerCase())?.id ?? "manual";
  const name = h("input", { value: slugify(e.label), "aria-label": "Name" });
  const groups: [string, string][] = [["cloud", "Cloud"], ["code", "Code"], ["ai", "AI"], ["other", "Other"]];
  const prov = h("select", { "aria-label": "Provider" }, ...groups.map(([g, t]) =>
    h("optgroup", { label: t }, ...catalog().providers.filter((p) => p.group === g).map((p) => h("option", { value: p.id, selected: p.id === hint }, p.label)))));
  const ends = h("input", { type: "date", value: e.expires_at ? e.expires_at.slice(0, 10) : "", "aria-label": "End date" });
  // A token captured on a self-hosted GitLab needs that server, not gitlab.com.
  const selfHosted = /^https:\/\/[^/]+$/.test(e.origin) && !/^https:\/\/(www\.)?gitlab\.com$/.test(e.origin);
  // The fields that the user typed in the extension win.
  const values: Record<string, string> = { ...(selfHosted ? { base_url: `${e.origin}/api/v4` } : {}), ...e.fields };
  const fieldRows = h("div", {});
  const showFields = (): void => {
    const ent = entryOf(prov.value);
    fieldRows.replaceChildren(...(ent?.fields ?? []).map((f) => {
      const inp = h("input", { value: values[f.key] ?? "", placeholder: f.placeholder ?? "", "aria-label": f.label, spellcheck: false, oninput: () => { values[f.key] = inp.value; } });
      return h("div", { class: "frow" }, h("span", { class: "fl" }, f.label), h("span", { class: "fc" }, inp));
    }));
  };
  prov.addEventListener("change", showFields);
  showFields();
  const row = (label: string, ...ctl: (Node | string)[]) => h("div", { class: "frow" }, h("span", { class: "fl" }, label), h("span", { class: "fc" }, ...ctl));
  const form = h("form", { class: "review", onsubmit: (ev: Event) => ev.preventDefault() },
    sec("REVIEW"),
    row("Name", name),
    row("Provider", prov),
    fieldRows,
    row("Value", h("span", {}, "Warden does not show the value.")),
    row("End date", ends),
    h("div", { class: "btnrow" },
      btn("Add to vault", async () => {
        const ent = entryOf(prov.value);
        if (!ent) return;
        const missing = ent.fields.find((f) => f.required && !(values[f.key] ?? "").trim());
        if (missing) return void toast("bad", "NOT ADDED", `Enter the ${missing.label}.`);
        try {
          await call({
            type: "inbox_accept",
            id: e.id,
            draft: {
              name: name.value.trim(), slug: slugify(name.value), kind: { type: "admin" }, provider: providerRef(ent, values),
              expires_at: ends.value ? new Date(`${ends.value}T00:00:00Z`).toISOString() : null,
              policy: { auto_rotate: ent.admin_rotates, interval: null, lead_time: 3 * DAY, grace: DAY },
              sinks: [], mcp: { allowed_hosts: [], header_name: "Authorization", header_template: "Bearer {{secret}}", run_with_secret: false }, tags: [],
            },
          });
          toast("ok", "ADDED", `${name.value} is in the vault.`);
          reload();
        } catch (ex) {
          toast("bad", "NOT ADDED", errText(ex));
        }
      }, "solid"),
      inlineConfirm("Reject", "Really reject?", async () => { try { await call({ type: "inbox_reject", id: e.id }); reload(); } catch (ex) { toast("bad", "NOT REJECTED", errText(ex)); } }),
      more > 0 ? h("span", { class: "hint" }, `${more} more ${more === 1 ? "token waits" : "tokens wait"}.`) : null));
  // Keep the auto redraw away while the user edits the form.
  form.addEventListener("input", () => form.setAttribute("data-dirty", ""));
  return [
    h("div", { class: "top" }, h("span", { class: "crumb" }, `CAPTURED ${relTime(e.captured_at).toUpperCase()} \u00B7 ${e.origin.toUpperCase()}`)),
    h("div", { class: "titlerow" }, h("h1", { class: "t", tabindex: -1 }, e.label), h("span", { class: "st due" }, h("span", { class: "d" }), "Waiting")),
    h("p", { class: "lede" }, `From ${e.origin}. Check the fields, then add the token.`),
    form,
  ];
}

export async function inbox(root: HTMLElement, sel?: string): Promise<void> {
  const entries = (await call<{ inbox: InboxEntry[] }>({ type: "inbox_list" })).inbox;
  S.inbox = entries.length;
  const reload = () => void S.refresh().then(() => inbox(root));
  const cur = entries.find((e) => e.id === sel) ?? entries[0];
  const ul = h("ul", { class: "rl", "aria-label": "Captured tokens" });
  const drawRows = () => {
    const q = inboxQuery.trim().toLowerCase();
    replace(
      ul,
      ...entries.filter((e) => !q || e.label.toLowerCase().includes(q) || e.origin.toLowerCase().includes(q)).map((e) =>
        h("li", {}, h("a", { class: "it", href: `#inbox/${e.id}`, "aria-current": e.id === cur?.id ? "true" : null },
          h("span", { class: "main" }, h("span", { class: "nm" }, e.label), h("span", { class: "sb2" }, e.origin)),
          h("span", { class: "rt" }, h("span", { class: "st due" }, h("span", { class: "d" }), "Waiting"), h("span", { class: "mn" }, relTime(e.captured_at)))))),
    );
  };
  drawRows();
  const list = listPane("Inbox", listHead("Search the inbox", inboxQuery, (v) => { inboxQuery = v; drawRows(); }),
    [h("span", {}, `${entries.length} CAPTURED ${entries.length === 1 ? "TOKEN" : "TOKENS"}`)],
    h("div", { class: "grow-col" }, ul, h("p", { class: "note-l" }, "A page cannot add a token by itself. You confirm each token here.")));
  if (!cur) {
    frame(root, "inbox", list, h("div", { class: "empty-state" },
      h("span", { class: "k" }, "INBOX"),
      h("h1", { class: "t", tabindex: -1 }, "Nothing waits"),
      h("p", {}, "Tokens that the browser extension or an AI tool captures show up here.")));
    return;
  }
  frame(root, "inbox", list, ...inboxDetail(cur, entries.length - 1, reload));
}
