/** Add wizard and settings. */
import { h, replace, type Child } from "./dom.js";
import { appPrefs, call, isTauri, listDevices, removeService, setAppPrefs, setOpenAtLogin, startService, quickUnlockInfo, listMcpClients, openUrl, unpairMcpClient, providerCatalog, updateProviderCatalog } from "./api.js";
import { chipGroup, focusId, inlineConfirm, placePicker, type PlaceType } from "./place.js";
import { S, btn, errText, field, fmtDate, frame, listHead, listPane, sec, slugify, toast } from "./view.js";
import { catalog, entryOf, providerFacts, providerLabel, providerPicker, providerRef, setCatalog } from "./providers.js";
import { buyCoffee } from "./coffee.js";
import { aiToolsList } from "./screens_connect.js";
import { opts, sinkView } from "./screens_tokens.js";
import type { AppPrefs, Coffee, Device, McpClient, Settings, Sink, Summary } from "./types.js";
import { DAY } from "./types.js";

const STEPS = ["THE PROVIDER", "THE TOKEN", "THE PLACES", "THE POLICY"];
const TITLES = ["Which provider", "The token", "Where it goes", "How often"];
const LEADS = [
  "Pick the site that issued the token. The word on the right says what Warden can do there.",
  "Warden keeps this admin token in the vault. It goes to the background service and nowhere else.",
  "Warden writes the new value to each place after each rotation, then reads it back.",
  "Warden rotates on this schedule. Agents use the token through Warden and never see it.",
];

const withId = <T extends HTMLElement>(el: T, id: string): T => { el.setAttribute("data-id", id); return el; };

type W = {
  step: number; provider: string; name: string; token: string; ends: string; config: string; parent: string; fields: Record<string, string>;
  sinks: Sink[]; type: PlaceType; f: Record<string, string>;
  auto: boolean; interval: string; lead: number; hosts: string;
};

const sample = (): Partial<W> =>
  isTauri ? {} : {
    provider: new URLSearchParams(location.search).get("provider") ?? "gitlab", name: "gitlab-ci-deploy", token: "glpat-sample", ends: "2027-02-01", type: "SSH FILE",
    f: { host: "build-01.example.org", user: "deploy", remote: "/etc/runner/config.toml", key: "runners.token", ssh: "~/.ssh/id_ed25519", known: "~/.ssh/known_hosts", format: "toml" },
    sinks: [{ type: "dotenv", path: "C:\\java\\workspace\\shop\\.env", key: "GITLAB_TOKEN" }],
  };

export async function wizard(root: HTMLElement, startStep = 1): Promise<void> {
  const admins = (await call<{ items: Summary[] }>({ type: "list_items" })).items.filter((s) => s.kind.type === "admin" && s.provider !== "manual");
  const settings = await call({ type: "get_settings" });
  const w: W = {
    step: startStep, provider: "gitlab", name: "", token: "", ends: "", config: "", parent: "", fields: {}, sinks: [], type: ".ENV", f: {},
    auto: true, interval: "", lead: 3, hosts: "", ...(startStep > 1 ? sample() : {}),
  };
  const err = h("div", { class: "err", role: "alert" });
  const picker = placePicker({ type: w.type, f: w.f });
  const draw = () => {
    err.textContent = "";
    const ent = entryOf(w.provider);
    // Warden cannot make new tokens at this provider: no derived tokens, no rotation.
    const manual = !ent || !(w.parent ? ent.derived_creates : ent.admin_rotates);
    const title = TITLES[w.step - 1];
    const lead = w.step === 2 && manual ? "Warden keeps this token in the vault and reminds you before it ends. It cannot make a new token at this provider." : LEADS[w.step - 1];
    const body = (): HTMLElement => {
      if (w.step === 1) {
        const facts = h("div", {}, providerFacts(ent, (u) => void openUrl(u)));
        return h("div", { class: "stack" }, providerPicker(w.provider, (k) => {
          w.provider = k;
          w.fields = {};
          facts.replaceChildren(providerFacts(entryOf(k), (u) => void openUrl(u)) ?? "");
        }), facts, catalogLine(draw));
      }
      if (w.step === 2) {
        return h(
          "div",
          { class: "grid2" },
          field("NAME", h("input", { value: w.name, placeholder: "gitlab-ci-deploy", oninput: (e: Event) => { w.name = (e.target as HTMLInputElement).value; } })),
          field("END DATE", h("input", { type: "date", value: w.ends, oninput: (e: Event) => { w.ends = (e.target as HTMLInputElement).value; } })),
          field(ent?.multiline ? "JSON KEY FILE" : manual ? "TOKEN VALUE" : "ADMIN TOKEN OR KEY", ent?.multiline
            ? h("textarea", { class: "secret", spellcheck: false, autocomplete: "off", value: w.token, placeholder: '{"type": "service_account", ...}', oninput: (e: Event) => { w.token = (e.target as HTMLTextAreaElement).value; } })
            : h("input", { type: "password", autocomplete: "off", value: w.token, oninput: (e: Event) => { w.token = (e.target as HTMLInputElement).value; } })),
          ...(ent?.fields ?? []).map((f) => field(`${f.label.toUpperCase()}${f.required ? "" : " (OPTIONAL)"}`, h("input", { value: w.fields[f.key] ?? "", placeholder: f.placeholder ?? "", spellcheck: false, oninput: (e: Event) => { w.fields[f.key] = (e.target as HTMLInputElement).value; } }))),
          ...(manual ? [] : [
            field("DERIVED FROM (OPTIONAL)", (() => { const s = h("select", { onchange: () => { w.parent = s.value; } }, h("option", { value: "" }, "none: this is an admin token"), ...admins.map((a) => h("option", { value: a.id, selected: a.id === w.parent }, a.name))); return s; })()),
            ...(ent && (ent.engine === "command" || ent.engine === "aws_iam") ? [field("PROVIDER CONFIG, JSON (OPTIONAL)", h("textarea", { placeholder: '{"base_url":"https://gitlab.example.org"}', spellcheck: false, value: w.config, oninput: (e: Event) => { w.config = (e.target as HTMLTextAreaElement).value; } }))] : []),
          ]),
        );
      }
      if (w.step === 3) return h("div", { class: "stack" }, picker.el, withId(btn("Add this place", addPlace, "solid"), "add-place"));
      return h(
        "div",
        { class: "grid2" },
        h("label", { class: "check" }, h("input", { type: "checkbox", checked: w.auto && !manual, disabled: manual, onchange: (e: Event) => { w.auto = (e.target as HTMLInputElement).checked; } }), "Rotate on its own"),
        h("span", {}),
        field("EVERY", (() => { const s = h("select", { onchange: () => { w.interval = s.value; } }, ...opts([7, 14, 30, 90], null, `default (${Math.round((settings["default_interval"] as number) / DAY)} d)`).map(([v, l]) => h("option", { value: v, selected: v === w.interval }, l))); return s; })()),
        field("BEFORE END DATE", (() => { const s = h("select", { onchange: () => { w.lead = Number(s.value); } }, ...opts([3, 7, 14], null, null).map(([v, l]) => h("option", { value: v, selected: v === String(w.lead) }, l))); return s; })()),
        field("MCP HOSTS (COMMA SEPARATED)", h("input", { value: w.hosts, placeholder: "gitlab.com", spellcheck: false, oninput: (e: Event) => { w.hosts = (e.target as HTMLInputElement).value; } })),
      );
    };

    const addPlace = () => {
      const s = picker.read();
      if (typeof s === "string") return void (err.textContent = s);
      w.sinks.push(s);
      picker.reset();
      draw();
      focusId("add-place");
    };

    const finish = async () => {
      let config: Record<string, unknown> = {};
      if (w.config.trim()) {
        try { config = JSON.parse(w.config) as Record<string, unknown>; } catch { return void (err.textContent = "The provider config is not valid JSON."); }
      }
      if (!ent) return void (err.textContent = "Pick a provider.");
      const hosts = w.hosts.split(",").map((x) => x.trim()).filter(Boolean);
      try {
        await call({
          type: "add_item",
          draft: {
            name: w.name.trim(), slug: slugify(w.name), kind: w.parent && !manual ? { type: "derived", parent: w.parent } : { type: "admin" },
            provider: providerRef(ent, w.fields, config), expires_at: w.ends ? new Date(`${w.ends}T00:00:00Z`).toISOString() : null,
            policy: { auto_rotate: w.auto && !manual, interval: w.interval ? Number(w.interval) * DAY : null, lead_time: w.lead * DAY, grace: DAY },
            sinks: w.sinks, mcp: { allowed_hosts: hosts, header_name: "Authorization", header_template: "Bearer {{secret}}", run_with_secret: false }, tags: [],
          },
          secret: w.token,
        });
        w.token = "";
        toast("ok", "ADDED", `${w.name} is in the vault.`);
        S.go("tokens");
      } catch (e) {
        err.textContent = errText(e);
      }
    };

    const next = () => {
      if (w.step === 2) {
        if (!w.name.trim()) return void (err.textContent = "Give the token a name.");
        if (!w.token) return void (err.textContent = manual ? "Enter the token." : "Enter the admin token.");
        const missing = ent?.fields.find((f) => f.required && !(w.fields[f.key] ?? "").trim());
        if (missing) return void (err.textContent = `Enter the ${missing.label}.`);
      }
      if (w.step === 3 && picker.dirty()) {
        // The user typed a place and did not add it: add it now, or show why not.
        const s = picker.read();
        if (typeof s === "string") return void (err.textContent = `This place is not complete. ${s} Or clear the fields.`);
        w.sinks.push(s);
        picker.reset();
      }
      if (w.step === 4) return void finish();
      w.step += 1;
      draw();
      focusId("wiz-next");
    };

    const steps = h("ul", { class: "rl", "aria-label": "Steps" }, ...STEPS.map((t, i) =>
      h("li", {}, h("div", { class: "it", "aria-current": i + 1 === w.step ? "step" : null },
        h("span", { class: "main" }, h("span", { class: "nm" }, `${i + 1}. ${t.charAt(0) + t.slice(1).toLowerCase()}`), h("span", { class: "sb2" }, i === 0 ? providerLabel(w.provider) : i === 1 ? (w.token ? "entered" : "not yet") : i === 2 ? `${w.sinks.length} ${w.sinks.length === 1 ? "place" : "places"}` : "schedule")),
        h("span", { class: "rt" }, h("span", { class: "mn" }, i + 1 < w.step ? "done" : i + 1 === w.step ? "now" : ""))))));
    const placesSoFar = w.sinks.length === 0 ? null : h("div", { class: "sofar" },
      sec(`PLACES · ${w.sinks.length}`),
      ...w.sinks.map((x, i) => { const v = sinkView(x); return h("div", { class: "pl" }, h("span", { class: "grow" }, h("span", { class: "a" }, v.sub), h("span", { class: "b" }, v.main)), h("button", { class: "link danger", type: "button", onclick: () => { w.sinks.splice(i, 1); draw(); } }, "Remove")); }));
    frame(
      root,
      "tokens",
      listPane("New token steps", null, [h("span", {}, `NEW TOKEN · STEP ${w.step} OF 4`)], h("div", { class: "grow-col" }, steps, placesSoFar)),
      h("div", { class: "top" }, h("span", { class: "crumb" }, `NEW TOKEN · STEP ${w.step} OF 4 · ${STEPS[w.step - 1]}`), h("a", { href: "#tokens", class: "btn" }, "Cancel")),
      h("h1", { class: "t", tabindex: -1 }, title),
      h("p", { class: "lede" }, lead),
      h("div", { class: "wbody" }, body()),
      err,
      h("div", { class: "btnrow" },
        w.step > 1 ? h("button", { class: "btn", type: "button", "data-id": "wiz-back", onclick: () => { w.step -= 1; draw(); focusId("wiz-back"); } }, "Back") : null,
        withId(btn(w.step === 4 ? "Add token" : `Next: ${["token", "places", "policy"][w.step - 1]}`, next, "solid"), "wiz-next")),
    );
  };
  draw();
}

/** "Providers from <date>" and a button that fetches the newest catalog. */
function catalogLine(redraw: () => void): HTMLElement {
  const msg = h("span", { class: "b" }, `Provider list from ${catalog().updated}.`);
  const b = h("button", { type: "button", class: "link" }, "Check for new providers");
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      const r = await updateProviderCatalog();
      setCatalog(await providerCatalog());
      if (r.old === r.new) {
        msg.textContent = `Provider list from ${r.new} is current.`;
        b.disabled = false;
      } else {
        toast("ok", "UPDATED", `Provider list from ${r.new}.`);
        redraw();
      }
    } catch (e) {
      msg.textContent = `Cannot fetch the provider list: ${errText(e)}`;
      b.disabled = false;
    }
  });
  return h("p", { class: "pv-cat" }, msg, " ", b);
}

// ----------------------------------------------------------------- settings

function row(title: string, sub: string | null, ...right: (Node | string)[]): HTMLElement {
  return h("div", { class: "row set" }, h("span", { class: "grow" }, h("span", { class: "a" }, title), sub ? h("span", { class: "b" }, sub) : null), ...right);
}

/** A settings row where the whole row is one label for its checkbox. */
function checkRow(title: string, sub: string | HTMLElement | null, input: HTMLInputElement): HTMLElement {
  return h("label", { class: "row set" }, h("span", { class: "grow" }, h("span", { class: "a" }, title), sub ? (typeof sub === "string" ? h("span", { class: "b" }, sub) : sub) : null), input);
}

function chk(on: boolean, change: (v: boolean) => void, disabled = false): HTMLInputElement {
  return h("input", { type: "checkbox", class: "chk", checked: on, disabled, onchange: (e: Event) => change((e.target as HTMLInputElement).checked) });
}

/** Settings > App: tray icon, login entries, close button and the background service. */
function appRows(p: AppPrefs, reload: () => void): HTMLElement[] {
  const noTray = "Needs the tray icon.";
  const hiddenSub = h("span", { class: "b" });
  const closeSub = h("span", { class: "b" });
  const save = async (patch: Partial<AppPrefs>, box: HTMLInputElement) => {
    const next = { show_tray: p.show_tray, start_hidden: p.start_hidden, close_to_tray: p.close_to_tray, ...patch };
    try {
      await setAppPrefs(next);
      Object.assign(p, next);
    } catch (e) {
      box.checked = !box.checked;
      toast("bad", "NOT SAVED", errText(e));
    }
    sync();
  };
  const hidden = chk(p.start_hidden, (v) => void save({ start_hidden: v }, hidden));
  const close = chk(p.close_to_tray, (v) => void save({ close_to_tray: v }, close));
  const tray = chk(p.show_tray, (v) => void save({ show_tray: v }, tray));
  const sync = () => {
    hidden.disabled = !p.show_tray;
    close.disabled = !p.show_tray;
    hiddenSub.textContent = p.show_tray ? "At login, the window stays closed. Click the tray icon to open it." : noTray;
    closeSub.textContent = p.show_tray ? "The close button hides the window. Use the tray menu to quit." : noTray;
  };
  sync();
  const login = chk(p.open_at_login, async (on) => {
    try {
      await setOpenAtLogin(on);
    } catch (e) {
      login.checked = !on;
      toast("bad", "NOT SAVED", errText(e));
    }
  });
  const service = async () => {
    try {
      if (p.service_installed) {
        await removeService();
        await S.refresh();
      } else {
        await startService();
      }
    } catch (e) {
      toast("bad", "NOT CHANGED", errText(e));
    }
    reload();
  };
  return [
    row("Background service", p.service_installed ? "On. The service starts at login and rotates tokens when this window is closed." : "Off. Tokens rotate only while the app runs.", p.service_installed ? inlineConfirm("Turn off", "Tokens stop rotating. Really turn off?", () => service(), "link") : btn("Turn on", () => void service())),
    checkRow("Show the tray icon", "Off: the close button quits the app. The background service keeps running.", tray),
    checkRow("Open Warden at login", "Starts the app when you sign in to this computer.", login),
    checkRow("Start in the tray", hiddenSub, hidden),
    checkRow("Close to the tray", closeSub, close),
  ];
}

const SECTIONS: { id: string; title: string; sub: string }[] = [
  { id: "rotation", title: "Rotation", sub: "Interval, background service" },
  { id: "app", title: "App", sub: "Tray, start at login" },
  { id: "security", title: "Security", sub: "Stay unlocked, quick unlock" },
  { id: "devices", title: "Devices", sub: "Rotators of this vault" },
  { id: "ai", title: "AI tools", sub: "Connect and pair" },
  { id: "coffee", title: "Coffee", sub: "The honor-system year" },
  { id: "about", title: "About", sub: "Version of the service" },
];
const LEDES: Record<string, string> = {
  rotation: "These settings apply to each token without its own setting.",
  app: "How the app behaves on this computer.",
  security: "Who can unlock the vault on this computer.",
  devices: "Each device that holds a copy of the vault.",
  ai: "Connect your AI tools. Warden adds itself to each tool and pairs it by itself.",
  coffee: "Warden is free and open source. One coffee a year stops the weekly note. Rotation works the same either way.",
  about: "The version of this app and of the background service.",
};
let settingsQuery = "";

export async function settings(root: HTMLElement, section?: string): Promise<void> {
  const sec0 = SECTIONS.find((x) => x.id === section) ?? SECTIONS[0]!;
  const me = sec0.id;
  const again = () => void settings(root, me);
  const cur = (await call({ type: "get_settings" })) as unknown as Settings;
  const save = async (patch: Partial<Settings>) => {
    Object.assign(cur, patch);
    try {
      if (!cur.keychain_cache) cur.quick_unlock = false;
      await call({ type: "set_settings", settings: { default_interval: cur.default_interval, coffee_reminder: cur.coffee_reminder, keychain_cache: cur.keychain_cache, quick_unlock: cur.quick_unlock } });
      if (patch.keychain_cache !== undefined) await settings(root, me);
    } catch (e) {
      toast("bad", "NOT SAVED", errText(e));
    }
  };
  const body: Child[] = [];
  const check = (title: string, sub: string | HTMLElement | null, on: boolean, change: (v: boolean) => void) =>
    checkRow(title, sub, h("input", { type: "checkbox", class: "chk", checked: on, onchange: (e: Event) => change((e.target as HTMLInputElement).checked) }));

  if (me === "rotation" || me === "app") {
    const app = await appPrefs().catch(() => null);
    const rows = app ? appRows(app, again) : [h("p", { class: "hint pad" }, "The app settings are not available.")];
    if (me === "rotation") {
      const now = Math.round(cur.default_interval / DAY);
      body.push(
        sec("SCHEDULE"),
        row("Default interval", "For each token without its own interval.",
          chipGroup("interval", "Default interval", opts([7, 14, 30, 90], now, null), String(now), (v) => { void save({ default_interval: Number(v) * DAY }); })),
        sec("BACKGROUND SERVICE"),
        ...(app ? [rows[0]!] : rows),
        h("div", { class: "line" }, h("span", { class: "tx" }, "Service version"), h("span", { class: "mono" }, S.app?.status?.version ?? "-")),
      );
    } else {
      body.push(sec("APP"), ...(app ? rows.slice(1) : rows));
    }
  } else if (me === "security") {
    const quick = await quickUnlockInfo().catch(() => ({ available: false, label: "" }));
    const lockForget = async () => {
      try {
        await call({ type: "lock_forget" });
        await S.refresh();
        S.go("unlock");
      } catch (e) {
        toast("bad", "NOT LOCKED", errText(e));
      }
    };
    body.push(
      sec("UNLOCK"),
      check("Stay unlocked", "Off: rotations wait until you unlock.", cur.keychain_cache, (v) => void save({ keychain_cache: v })),
      ...(quick.available && cur.keychain_cache
        ? [check(`Unlock with ${quick.label}`, "Lock keeps the key on this device, and your fingerprint, face or PIN unlocks it. It stops a person at your keyboard. It does not stop malware that runs as you.", cur.quick_unlock, (v) => void save({ quick_unlock: v }))]
        : []),
      row("Lock and forget", "Locks the vault and removes the cached key. The next unlock needs your password.", btn("Lock and forget", () => void lockForget())),
    );
  } else if (me === "devices") {
    const devices: Device[] = await listDevices().catch(() => []);
    body.push(
      sec("DEVICES", String(devices.length)),
      ...(devices.length === 0 ? [h("p", { class: "hint pad" }, "No device is registered.")] : []),
      ...devices.map((d) => row(`${d.name}${d.id === S.app?.status?.device_id ? " \u00B7 this device" : ""}`, d.last_seen ? `last change ${fmtDate(d.last_seen)}` : "no change yet", h("span", { class: "mono" }, `ROTATOR \u00B7 ${d.is_rotator_for}`))),
    );
  } else if (me === "ai") {
    const clients: McpClient[] = await listMcpClients().catch(() => []);
    const aiTools = await aiToolsList(again);
    const pairBox = h("div", { class: "stack" });
    const pairName = h("input", { placeholder: "Claude Code", "aria-label": "Name of the AI tool" });
    const pairCaps = h("select", { "aria-label": "Access" }, h("option", { value: "use" }, "USE"), h("option", { value: "admin" }, "USE + POLICY"));
    const capsLabel = (c: string[]) => (c.includes("mcp_admin") ? "USE + POLICY" : "USE");
    body.push(
      sec("AI TOOLS"),
      aiTools,
      sec("PAIRED", String(clients.length)),
      ...(clients.length === 0 ? [h("p", { class: "hint pad" }, "No AI tool is paired. Connect one above.")] : []),
      ...clients.map((c) => row(`${c.name} \u00B7 paired ${fmtDate(c.paired_at)}`, null, h("span", { class: "mono" }, capsLabel(c.capabilities)), inlineConfirm("Unpair", `Unpair ${c.name}?`, async () => { try { await unpairMcpClient(c.id); again(); } catch (e) { toast("bad", "NOT UNPAIRED", errText(e)); } }))),
      sec("ADVANCED"),
      h("p", { class: "hint pad" }, "Pair an AI tool by hand. You get a pairing token to give to the tool."),
      h("div", { class: "grid2" }, field("NAME OF THE AI TOOL", pairName), field("ACCESS", pairCaps)),
      h("div", { class: "btnrow" }, btn("Pair client", async () => {
        if (!pairName.value.trim()) return;
        try {
          const caps = pairCaps.value === "admin" ? ["mcp_use", "mcp_admin"] : ["mcp_use"];
          const r = await call({ type: "pair", name: pairName.value.trim(), capabilities: caps });
          replace(pairBox, h("div", { class: "paired", "data-keep-open": "" }, h("span", { class: "k" }, "PAIRING TOKEN, SHOWN ONCE"), h("span", { class: "v" }, String(r["token"])), h("span", { class: "hint" }, "Give it to the client as the env var WARDEN_TOKEN.")));
          pairName.value = "";
        } catch (e) {
          toast("bad", "NOT PAIRED", errText(e));
        }
      })),
      pairBox,
    );
  } else if (me === "coffee") {
    const coffee = (await call({ type: "coffee_status" })) as unknown as Coffee;
    S.coffee = coffee;
    const year = new Date().getFullYear();
    body.push(
      sec(`COFFEE \u00B7 ${year}`),
      h("div", { class: "line" }, h("span", { class: "tx" }, "Status"), h("span", { class: "mono" }, coffee.paid_year === year ? "Paid. Thank you." : "Not paid yet")),
      coffee.ticket ? h("div", { class: "line" }, h("span", { class: "tx" }, "Ticket"), h("span", { class: "mono" }, coffee.ticket)) : null,
      check("Show the weekly coffee note", null, cur.coffee_reminder, (v) => void save({ coffee_reminder: v })),
      h("div", { class: "btnrow" }, btn("Buy a coffee", async () => { if (await buyCoffee()) again(); }, "solid"), coffee.price_label ? h("span", { class: "hint" }, coffee.price_label) : null),
    );
  } else {
    body.push(
      sec("VERSIONS"),
      h("div", { class: "line" }, h("span", { class: "tx" }, "Service version"), h("span", { class: "mono" }, S.app?.status?.version ?? "-")),
      h("div", { class: "line" }, h("span", { class: "tx" }, "Device"), h("span", { class: "mono" }, S.app?.computer_name ?? S.app?.status?.device_id.slice(-8).toUpperCase() ?? "-")),
    );
  }

  const ul = h("ul", { class: "rl", "aria-label": "Settings sections" });
  const drawRows = () => {
    const q = settingsQuery.trim().toLowerCase();
    replace(ul, ...SECTIONS.filter((x) => !q || x.title.toLowerCase().includes(q) || x.sub.toLowerCase().includes(q)).map((x) =>
      h("li", {}, h("a", { class: "it", href: `#settings/${x.id}`, "aria-current": x.id === me ? "true" : null }, h("span", { class: "main" }, h("span", { class: "nm" }, x.title), h("span", { class: "sb2" }, x.sub))))));
  };
  drawRows();
  frame(root, "settings",
    listPane("Settings", listHead("Search settings", settingsQuery, (v) => { settingsQuery = v; drawRows(); }), [h("span", {}, "SETTINGS")], ul),
    h("div", { class: "top" }, h("span", { class: "crumb" }, "SETTINGS \u00B7 THIS DEVICE")),
    h("h1", { class: "t", tabindex: -1 }, sec0.title),
    h("p", { class: "lede" }, LEDES[me] ?? ""),
    ...body,
  );
}
