import { appState, isTauri, listen, call, runDaemon, providerCatalog } from "./api.js";
import { setCatalog } from "./providers.js";
import { S, errText, errorScreen } from "./view.js";
import * as start from "./screens_start.js";
import * as tok from "./screens_tokens.js";
import * as setup from "./screens_setup.js";
import { connect } from "./screens_connect.js";
import { tray } from "./screens_tray.js";
import type { Kit } from "./types.js";

const root = document.getElementById("app") as HTMLElement;
const SAMPLE_KIT: Kit = { secret_key: "A3-7KQ2M-9XW4T-PR8D6-F2HNC-5JV9Q", vault: "0193f2c4-8e1a-7b3d-9a52-4c6e1f0d2b77", device: "PAUL-LAPTOP", ticket: "AIVW-2026-6909" };

function route(): string {
  return location.hash.replace(/^#/, "");
}

S.go = (r: string) => {
  if (route() === r) void render();
  else location.hash = `#${r}`;
};

S.refresh = async () => {
  S.app = await appState();
  if (S.app.daemon_up) {
    try {
      S.coffee = (await call({ type: "coffee_status" })) as never;
    } catch { /* locked or old daemon */ }
    S.inbox = S.app.status?.inbox_count ?? 0;
  }
};

/** In the Tauri shell the state decides the screen. In the browser the hash decides. */
function gate(r: string): string | null {
  const a = S.app;
  if (!a) return null;
  // The Emergency Kit shows the Secret Key once. Never route away from it.
  if (r === "kit" && S.kit) return null;
  // First run: no vault means no client token, so the daemon cannot answer yet.
  if (!a.vault_exists) return S.firstRunPledged ? "init" : "pledge";
  // The AI tools screen writes the pairing file itself, so it needs no daemon.
  if (r === "connect") return null;
  if (!a.daemon_up) return "down";
  if (S.coffee && !S.coffee.pledged) return "pledge";
  if (a.status?.locked) return "unlock";
  if (["pledge", "init", "unlock", "down"].includes(r)) return "tokens";
  return null;
}

let seq = 0;
let lastRoute = "";

/** True when a form is open, has focus or holds typed text. A timer must not redraw then. */
function formBusy(): boolean {
  if (document.querySelector("[data-keep-open], [data-dirty]")) return true;
  const a = document.activeElement;
  return !!a && root.contains(a) && ["INPUT", "TEXTAREA", "SELECT"].includes(a.tagName);
}

let autoStarted = false;
/** The first-run screens keep the poster style. All other screens use the compact shell. */
const POSTER = new Set(["pledge", "init", "kit", "unlock", "connect", "down"]);
/** Tokens and its detail are one screen: a click on a row does not move the focus. */
const section = (r: string): string => (r.startsWith("detail") ? "tokens" : r === "" ? "tokens" : r.split("/")[0] ?? "");

/** Draw the screen. After a change of screen, focus goes to the headline. */
async function render(): Promise<void> {
  const had = document.activeElement?.closest(".rl") !== null && document.activeElement !== document.body;
  await draw();
  const r = route();
  if (section(r) !== section(lastRoute) || lastRoute === "") {
    lastRoute = r;
    const hd = root.querySelector("h1");
    if (hd) {
      hd.setAttribute("tabindex", "-1");
      hd.focus({ preventScroll: true });
    }
  } else {
    lastRoute = r;
    // The list redraws on a click. Keep the focus on the selected row for a keyboard user.
    if (had) root.querySelector<HTMLElement>(".rl [aria-current]")?.focus({ preventScroll: true });
  }
}

async function draw(): Promise<void> {
  const mine = ++seq;
  let r = route() || "tokens";
  try {
    if (!S.app) await S.refresh();
    // The user never starts the daemon by hand: when a vault exists and the daemon is down,
    // start it once (no login entry, so the Settings choice stays). "down" shows only on failure.
    if (isTauri && S.app?.vault_exists && !S.app.daemon_up && !autoStarted) {
      autoStarted = true;
      await (S.service ?? runDaemon()).catch(() => {});
      await S.refresh();
    }
    if (isTauri) {
      const forced = r === "kit" && S.kit ? null : gate(r);
      if (forced && forced !== r) {
        r = forced;
        history.replaceState(null, "", `#${r}`);
      }
    }
    if (mine !== seq) return;
    const [name, arg] = r.split("/") as [string, string | undefined];
    root.className = POSTER.has(name) ? "app poster" : "app shell";
    switch (name) {
      case "pledge": return start.pledge(root);
      case "unlock": return start.unlock(root, isTauri ? undefined : SAMPLE_KIT);
      case "init": return start.init(root);
      case "kit": if (!isTauri && !S.kit) S.kit = SAMPLE_KIT; return start.kit(root);
      case "connect": return await connect(root);
      case "down": return start.down(root);
      case "detail": return await tok.tokens(root, arg);
      case "wizard": return await setup.wizard(root, Number(arg ?? 1) || 1);
      case "settings": return await setup.settings(root, arg);
      case "inbox": return await tok.inbox(root, arg);
      case "audit": return await tok.auditScreen(root);
      default: return await tok.tokens(root);
    }
  } catch (e) {
    if (mine === seq) errorScreen(root, errText(e), () => void render());
  }
}

window.addEventListener("hashchange", () => void render());
// Ctrl+K puts the focus on the search field of the list pane.
window.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    const q = document.getElementById("q");
    if (q) {
      e.preventDefault();
      q.focus();
    }
  }
});

async function boot(): Promise<void> {
  // The tray popup window draws only the popup, without the app shell.
  if (location.hash === "#tray") return void (await tray(root));
  // The backend has the newest catalog (bundled or fetched). The bundled copy stands in until then.
  await providerCatalog().then(setCatalog).catch(() => undefined);
  await S.refresh().catch(() => undefined);
  if (isTauri) {
    await listen("navigate", (to: string) => S.go(to));
    // A lock or a stopped service always redraws. Other changes wait while the user types.
    const gateKey = (): string => `${S.app?.daemon_up}|${S.app?.status?.locked}`;
    const refresh = (): void => {
      const before = gateKey();
      void S.refresh().then(() => { if (gateKey() !== before || !formBusy()) return render(); });
    };
    await listen("state-changed", refresh);
    setInterval(() => {
      if (["tokens", "detail", "inbox"].includes(route().split("/")[0] ?? "")) refresh();
    }, 20000);
  }
  await render();
}

void boot();
