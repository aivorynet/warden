// Popup. The token value stays in this module's memory and goes only to the native host.

import { collectPageText } from "./collect.js";
import { CATALOG } from "./catalog.gen.js";
import { defaultLabel, detectTokens, preferKnown, providerFromHost, maskPair, maskValue, type Candidate } from "./detect.js";
import { entryOf, fieldDefault, fieldsToSend, joinValue, missingFields, needsTyping, oldHostLosesFields, splitValue, typeId, valueParts } from "./entry.js";
import { ago, originOf, sendToHost, type HostReply, type InboxAdd } from "./host.js";
import type { Pending } from "./background.js";
import type { Draft } from "./draft.js";

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;

let origin: string | null = null;
/** The value found on the page. `null` while the user types the value. */
let current: Candidate | null = null;
/** The value inputs, in the order of `valueParts`. */
let parts: string[] = [];
/** Field values that the user typed, by "<type>.<key>". */
const edited = new Map<string, string>();
/** The name that the popup filled in. The user changed it when the input differs. */
let autoName = "";
let offline = false;
/** The Warden app reads provider fields. */
let acceptsFields = false;
/** Settles when the first host reply is there. */
let hostReady: Promise<void> = Promise.resolve();

/** Show or hide the warning for an unreachable Warden. Save stays off while it shows. */
function setOffline(v: boolean): void {
  offline = v;
  $("offline").hidden = !v;
  ($("send") as HTMLButtonElement).disabled = v;
}

function setMsg(text: string, error = false): void {
  const m = $("msg");
  m.textContent = text;
  m.className = error ? "note err" : "note";
}

function mask(c: Candidate): string {
  return c.provider === "aws" && c.value.includes(":") ? maskPair(c.value) : maskValue(c.value);
}

const GROUPS: [string, string][] = [["cloud", "Cloud"], ["code", "Code"], ["ai", "AI"], ["other", "Other"]];

/** Fill the type list from the catalog, grouped. */
function buildProviderOptions(): void {
  const sel = $("provider") as HTMLSelectElement;
  sel.textContent = "";
  for (const [g, title] of GROUPS) {
    const entries = CATALOG.providers.filter((p) => p.group === g);
    if (entries.length === 0) continue;
    const og = document.createElement("optgroup");
    og.label = title;
    for (const e of entries) og.append(new Option(e.label, e.id));
    sel.append(og);
  }
}
buildProviderOptions();

const typeSelect = (): HTMLSelectElement => $("provider") as HTMLSelectElement;

function input(label: string, value: string, opts: { placeholder: string; secret?: boolean; multiline?: boolean }, onInput: (v: string) => void): HTMLElement {
  const l = document.createElement("label");
  l.className = "field";
  const t = document.createElement("span");
  t.className = "lbl";
  t.textContent = label;
  const i = document.createElement(opts.multiline ? "textarea" : "input");
  i.className = "box mono";
  i.placeholder = opts.placeholder;
  i.spellcheck = false;
  i.autocomplete = "off";
  if (i instanceof HTMLInputElement) i.type = opts.secret ? "password" : "text";
  i.value = value;
  i.addEventListener("input", () => onInput(i.value));
  l.append(t, i);
  return l;
}

function fieldValue(id: string, key: string): string {
  return edited.get(`${id}.${key}`) ?? (origin ? fieldDefault(id, key, origin, current === null) : "");
}

/** Keep the form in the service worker, so that it survives a click on the page. */
function saveDraft(): void {
  if (!origin || $("form").hidden) return;
  const draft: Draft = {
    type: typeSelect().value,
    current,
    parts,
    name: ($("label") as HTMLInputElement).value,
    autoName,
    expires: ($("expires") as HTMLInputElement).value,
    edited: [...edited],
  };
  void chrome.runtime.sendMessage({ type: "draft_put", origin, draft }).catch(() => undefined);
}

function restoreDraft(d: Draft): void {
  current = d.current;
  parts = d.parts;
  autoName = d.autoName;
  edited.clear();
  for (const [k, v] of d.edited) edited.set(k, v);
  typeSelect().value = d.type;
  ($("label") as HTMLInputElement).value = d.name;
  ($("expires") as HTMLInputElement).value = d.expires;
  if (current) $("masked").textContent = mask(current);
  $("form").hidden = false;
  drawType();
  setMsg("Your last entry is still here.");
}

/** Forget the form and its draft. */
function resetForm(): void {
  current = null;
  parts = [];
  edited.clear();
  ($("label") as HTMLInputElement).value = "";
  ($("expires") as HTMLInputElement).value = "";
  $("typed").replaceChildren();
  $("cands").replaceChildren();
  $("cands").hidden = true;
  $("form").hidden = true;
  if (origin) void chrome.runtime.sendMessage({ type: "draft_clear", origin }).catch(() => undefined);
}

/** Draw the parts of the form that depend on the type: value inputs, fields and the default name. */
function drawType(): void {
  const id = typeSelect().value;
  if (current && needsTyping(id, current.value)) {
    parts = splitValue(id, current.value);
    current = null;
  }
  $("found").hidden = current === null;
  $("typed").hidden = current !== null;
  $("typed").replaceChildren(
    ...(current ? [] : valueParts(id).map((p, n) => input(p.label, parts[n] ?? "", p, (v) => { parts[n] = v; }))),
  );
  const fields = entryOf(id)?.fields ?? [];
  $("fields").hidden = fields.length === 0;
  $("fields").replaceChildren(
    ...fields.map((f) =>
      input(f.required ? f.label : `${f.label} (optional)`, fieldValue(id, f.key), { placeholder: f.placeholder ?? "" }, (v) => {
        edited.set(`${id}.${f.key}`, v);
      }),
    ),
  );
  $("fieldnote").hidden = !fields.some((f) => f.required);
  const name = $("label") as HTMLInputElement;
  if (!name.value || name.value === autoName) {
    autoName = defaultLabel(id, origin ? new URL(origin).hostname : undefined);
    name.value = autoName;
  }
  saveDraft();
}

/** Open the form with empty value inputs. `value` fills them when the user changes a found value. */
function enterValue(value = ""): void {
  if (!origin) {
    setMsg("Open the web page of the token first, or add the token in the Warden app.", true);
    return;
  }
  if ($("form").hidden) typeSelect().value = typeId(providerFromHost(new URL(origin).hostname));
  current = null;
  parts = splitValue(typeSelect().value, value);
  document.querySelectorAll<HTMLInputElement>('input[name="cand"]').forEach((r) => (r.checked = false));
  $("form").hidden = false;
  drawType();
  $("typed").querySelector<HTMLElement>("input, textarea")?.focus();
}

function changeType(): void {
  // Keep what the user typed when the new type has other inputs.
  if (!current) parts = splitValue(typeSelect().value, parts.map((p) => p.trim()).filter(Boolean).join(":"));
  drawType();
}

function select(c: Candidate): void {
  current = c;
  parts = [];
  $("masked").textContent = mask(c);
  typeSelect().value = typeId(c.provider);
  $("form").hidden = false;
  drawType();
  document.querySelectorAll<HTMLInputElement>('input[name="cand"]').forEach((r) => {
    r.checked = r.value === mask(c);
  });
}

function showCandidates(all: Candidate[]): void {
  const cands = preferKnown(all);
  const box = $("cands");
  box.replaceChildren();
  $("form").hidden = true;
  current = null;
  if (cands.length === 0) {
    box.hidden = true;
    setMsg("No token found. Type or paste it here.");
    enterValue();
    return;
  }
  setMsg(`${cands.length} possible ${cands.length === 1 ? "token" : "tokens"} found.`);
  box.hidden = cands.length === 1;
  for (const c of cands) {
    const l = document.createElement("label");
    l.className = "cand";
    const r = document.createElement("input");
    r.type = "radio";
    r.name = "cand";
    r.value = mask(c);
    r.addEventListener("change", () => select(c));
    const t = document.createElement("span");
    t.className = "ct";
    const v = document.createElement("span");
    v.className = "mono";
    v.textContent = mask(c);
    const k = document.createElement("span");
    k.textContent = c.kind;
    t.append(v, k);
    l.append(r, t);
    box.append(l);
  }
  if (cands[0]) select(cands[0]);
}

async function scan(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  origin = originOf(tab?.url);
  if (!tab?.id || !origin) {
    setMsg("This page cannot be scanned.", true);
    return;
  }
  $("page").textContent = `${new URL(origin).hostname} · ${tab.title ?? ""}`.trim();
  try {
    const res = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: collectPageText });
    const texts = (res[0]?.result as string[] | undefined) ?? [];
    const seen = new Set<string>();
    const cands = texts
      .flatMap((t) => detectTokens(t, new URL(origin as string).hostname))
      .filter((c) => !seen.has(c.value) && seen.add(c.value));
    showCandidates(cands);
  } catch {
    setMsg("Warden cannot read this page.", true);
  }
}

async function send(ev: SubmitEvent): Promise<void> {
  ev.preventDefault();
  if (!origin || offline || $("form").hidden) return;
  const id = typeSelect().value;
  const value = current ? current.value : joinValue(parts);
  if (!value) {
    setMsg(`Enter the ${valueParts(id).find((_, n) => !(parts[n] ?? "").trim())?.label ?? "token"}.`, true);
    return;
  }
  const values = Object.fromEntries((entryOf(id)?.fields ?? []).map((f) => [f.key, fieldValue(id, f.key)]));
  const fields = fieldsToSend(id, values, origin);
  const btn = $("send") as HTMLButtonElement;
  btn.disabled = true;
  await hostReady;
  if (!offline && !acceptsFields && oldHostLosesFields(fields, origin)) {
    btn.disabled = false;
    setMsg("This Warden app cannot read the fields of this type. Update it to 2026.12.1 or newer.", true);
    return;
  }
  const expires = ($("expires") as HTMLInputElement).value;
  const msg: InboxAdd = {
    type: "inbox_add",
    origin,
    label: ($("label") as HTMLInputElement).value.trim(),
    provider_hint: id,
    value,
    ...(Object.keys(fields).length ? { fields } : {}),
    ...(expires ? { expires_at: `${expires}T00:00:00Z` } : {}),
  };
  const reply = await sendToHost(msg);
  btn.disabled = offline;
  if (reply.type === "error" && reply.code === "unavailable") setOffline(true);
  if (reply.type === "inbox_added" || reply.type === "extension_saved") {
    resetForm();
    const missing = missingFields(id, fields).map((f) => f.label);
    setMsg(missing.length ? `Sent to the Warden Inbox. Complete it there: ${missing.join(", ")}.` : savedMessage(reply));
    await refreshInbox();
  } else if (reply.type === "error") {
    if (reply.code !== "unavailable") setMsg(reply.message, true);
  }
}

/** Text for the result of a save. An older daemon answers `inbox_added`. */
export function savedMessage(reply: HostReply): string {
  if (reply.type === "extension_saved") {
    if (reply.item) return `Saved to Warden as ${reply.name}`;
    return `Sent to the Warden Inbox (could not check it with ${reply.provider})`;
  }
  return "Sent. Confirm it in the Warden app.";
}

async function refreshInbox(): Promise<void> {
  const list = $("inbox");
  const status = $("status");
  const reply = await sendToHost({ type: "inbox_list" });
  list.replaceChildren();
  acceptsFields = reply.accepts_fields === true;
  setOffline(reply.type === "error" && reply.code === "unavailable");
  if (reply.type === "inbox") {
    status.textContent = "connected";
    status.className = "status ok";
    if (reply.inbox.length === 0) {
      const p = document.createElement("p");
      p.className = "note";
      p.textContent = "Nothing is waiting.";
      list.append(p);
    }
    for (const e of reply.inbox) {
      const row = document.createElement("div");
      row.className = "row";
      const t = document.createElement("div");
      t.className = "t";
      const a = document.createElement("span");
      a.textContent = e.label;
      const b = document.createElement("span");
      b.textContent = `${e.origin.replace(/^https?:\/\//, "")} · ${ago(e.captured_at)}`;
      t.append(a, b);
      const st = document.createElement("span");
      st.className = "st";
      // Without the desktop app the user accepts with the CLI. Name both.
      st.textContent = "accept in app or awd inbox";
      st.title = "Accept it in the Warden app, or run: awd inbox accept <id>";
      row.append(t, st);
      list.append(row);
    }
    return;
  }
  const unreachable = reply.type === "error" && reply.code === "unavailable";
  status.textContent = unreachable ? "offline" : "connected";
  status.className = unreachable ? "status bad" : "status ok";
  const p = document.createElement("p");
  p.className = "note";
  p.textContent = unreachable ? "Start the Warden app to see the inbox." : "The inbox list is visible in the Warden app.";
  list.append(p);
}

async function init(): Promise<void> {
  $("scan").addEventListener("click", () => void scan());
  $("manual").addEventListener("click", () => { setMsg(""); resetForm(); enterValue(); });
  $("edit").addEventListener("click", () => enterValue(current?.value ?? ""));
  typeSelect().addEventListener("change", changeType);
  $("form").addEventListener("input", saveDraft);
  $("form").addEventListener("submit", (e) => void send(e as SubmitEvent));
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const o = originOf(tab?.url);
  $("page").textContent = o ? new URL(o).hostname : "this page cannot be captured";
  hostReady = refreshInbox();
  const p = (await chrome.runtime.sendMessage({ type: "take_pending" })) as Pending | null;
  if (p) {
    origin = p.origin;
    if (p.origin) $("page").textContent = `${new URL(p.origin).hostname} · selection`;
    if (p.error) {
      if (p.origin) enterValue();
      setMsg(p.origin ? `${p.error} Type or paste it here.` : p.error, true);
    } else showCandidates(p.candidates);
  } else {
    origin = o;
    const d = o ? ((await chrome.runtime.sendMessage({ type: "draft_get", origin: o })) as Draft | null) : null;
    // The user can be faster than the reply.
    if (d && $("form").hidden) restoreDraft(d);
  }
}

void init();
