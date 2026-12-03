/** Connect AI tools to the Warden MCP server: the first-run screen and the Settings list. */
import { h, replace } from "./dom.js";
import { mcpSetupConnect, mcpSetupList, mcpSetupRemove } from "./api.js";
import { S, btn, cta, errText, eyebrow, simpleBar, toast } from "./view.js";
import type { AiClient } from "./types.js";


function row(c: AiClient, ...right: (Node | string)[]): HTMLElement {
  return h(
    "div",
    { class: c.installed ? "row set" : "row set muted" },
    h("span", { class: "grow" }, h("span", { class: "a" }, c.name), h("span", { class: "b" }, c.installed ? c.config : "not found")),
    ...right,
  );
}

function report(results: { id: string; ok: boolean; message: string }[], names: Map<string, string>): void {
  for (const r of results) {
    const name = names.get(r.id) ?? r.id;
    if (r.ok) toast("ok", name.toUpperCase(), `${r.message}. Restart the tool to load it.`);
    else toast("bad", `${name.toUpperCase()} NOT CONNECTED`, r.message);
  }
}

/** One-time screen after the Emergency Kit: a checkbox for each installed tool. */
export async function connect(root: HTMLElement): Promise<void> {
  const clients = await mcpSetupList().catch(() => [] as AiClient[]);
  const finish = async () => {
    // Wait for the service start from the vault creation, then read the new state.
    await S.service;
    S.service = null;
    await S.refresh();
    S.go("tokens");
  };
  const picks = new Map<string, HTMLInputElement>();
  // The first-run rows use a plain status word. The Settings list keeps `row`.
  const state = (word: string, cls = ""): HTMLElement => h("span", { class: `st ${cls}`.trim() }, h("span", { class: "d" }), word);
  const rows = clients.map((c) => {
    const name = h("span", { class: "grow" }, h("span", { class: "a" }, c.name), c.installed ? h("span", { class: "b" }, c.config) : null);
    if (!c.installed) return h("div", { class: "row muted" }, name, state("Not found", "reminder"));
    const box = h("input", { type: "checkbox", id: `pick-${c.id}`, checked: !c.connected, disabled: c.connected });
    picks.set(c.id, box);
    return h("div", { class: "row" }, name, c.connected ? state("Connected") : h("label", { class: "pick", for: box.id }, box, "Connect"));
  });
  const go = cta("Connect", async () => {
    const ids = [...picks].filter(([, b]) => b.checked && !b.disabled).map(([id]) => id);
    if (ids.length === 0) return finish();
    go.disabled = true;
    try {
      report(await mcpSetupConnect(ids), new Map(clients.map((c) => [c.id, c.name])));
      finish();
    } catch (e) {
      toast("bad", "NOT CONNECTED", errText(e));
      go.disabled = false;
    }
  });
  replace(
    root,
    simpleBar(null),
    h(
      "div",
      { class: "pair" },
      h(
        "form",
        { onsubmit: (e: Event) => e.preventDefault() },
        eyebrow("STEP 4 OF 4 · AI TOOLS"),
        h("h1", { class: "disp" }, "Connect your AI tools"),
        h("p", { class: "lead" }, "Warden adds itself to the tools you pick. You can unpair a tool at any time. An AI tool never sees a secret value."),
        h("div", { class: "rows" }, ...(rows.length ? rows : [h("div", { class: "empty" }, "No AI tool found.")])),
        h("div", { class: "acts" }, go, btn("Skip", finish)),
      ),
    ),
  );
}

/** Remove with an inline question. No browser dialog. */
function removeControl(c: AiClient, reload: () => void): HTMLElement {
  const wrap = h("span", { class: "inline-ask" });
  const ask = () => {
    replace(
      wrap,
      h("span", { class: "small", role: "alert" }, `Remove Warden from ${c.name} and unpair it?`),
      h("button", { class: "link danger", type: "button", onclick: async () => {
        try {
          await mcpSetupRemove(c.id);
          reload();
        } catch (e) {
          toast("bad", "NOT REMOVED", errText(e));
          idle();
        }
      } }, "Yes, remove"),
      h("button", { class: "link", type: "button", onclick: () => idle() }, "Cancel"),
    );
  };
  const idle = () => replace(wrap, h("button", { class: "link danger", type: "button", onclick: ask }, "Remove"));
  idle();
  return wrap;
}

/** The list for Settings > AI tools: connect or remove each tool. */
export async function aiToolsList(reload: () => void): Promise<HTMLElement> {
  const clients = await mcpSetupList().catch(() => [] as AiClient[]);
  const names = new Map(clients.map((c) => [c.id, c.name]));
  return h(
    "div",
    { class: "rows" },
    ...clients.map((c) => {
      if (!c.installed) return row(c, h("span", { class: "mono small steel" }, "NOT FOUND"));
      if (c.connected) {
        return row(
          c,
          h("span", { class: "mono small" }, "CONNECTED"),
          removeControl(c, reload),
        );
      }
      return row(c, btn("Connect", async () => {
        try {
          report(await mcpSetupConnect([c.id]), names);
          reload();
        } catch (e) {
          toast("bad", "NOT CONNECTED", errText(e));
        }
      }));
    }),
  );
}
