import { mockApp, mockCall } from "./mock.js";
import type { AiClient, AppPrefs, AppState, Catalog, ConnectResult, Device, Kit, McpClient } from "./types.js";
import { BUNDLED_CATALOG } from "./catalog.gen.js";

type Invoke = (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
type Listen = (event: string, cb: (e: { payload: unknown }) => void) => Promise<() => void>;
declare global {
  interface Window {
    __TAURI__?: { core: { invoke: Invoke }; event: { listen: Listen } };
  }
}

/** True inside the Tauri shell. In a plain browser the UI runs on sample data. */
export const isTauri = typeof window.__TAURI__ !== "undefined";

export class ApiError extends Error {
  constructor(public code: string, message: string) {
    super(message);
  }
}

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return (await window.__TAURI__!.core.invoke(cmd, args)) as T;
  } catch (e) {
    throw new ApiError("backend", typeof e === "string" ? e : String(e));
  }
}

/** Send a request to the daemon. An `error` response becomes an ApiError. */
export async function call<T = Record<string, any>>(req: Record<string, unknown>): Promise<T> {
  const resp = (isTauri ? await invoke<Record<string, any>>("daemon_call", { request: req }) : await mockCall(req)) as Record<string, any>;
  if (resp["type"] === "error") throw new ApiError(String(resp["code"]), String(resp["message"]));
  return resp as T;
}

export const appState = (): Promise<AppState> => (isTauri ? invoke("app_state") : mockApp());
export const signPledge = (): Promise<void> => (isTauri ? invoke("sign_pledge") : mockCall({ type: "sign_pledge", user: "preview" }).then(() => undefined));
export const initVault = (password: string, deviceName: string): Promise<Kit> =>
  isTauri ? invoke("init_vault", { password, deviceName }) : mockCall({ type: "init" }).then((r) => r["kit"] as Kit);
/** Whether the OS user check exists on this device, and its name for the button. */
export type QuickInfo = { available: boolean; label: string };
export const quickUnlockInfo = (): Promise<QuickInfo> => (isTauri ? invoke("quick_unlock_info") : Promise.resolve({ available: true, label: "Windows Hello" }));
/** Run the OS user check in the app, then unlock. A cancelled check throws an ApiError. */
export async function quickUnlock(): Promise<void> {
  const resp = (isTauri ? await invoke<Record<string, any>>("quick_unlock") : await mockCall({ type: "unlock_quick" })) as Record<string, any>;
  if (resp["type"] === "error") throw new ApiError(String(resp["code"]), String(resp["message"]));
}
/** Lock the vault. The background service keeps running. */
export const lockVault = async (): Promise<void> => {
  await call({ type: "lock" });
};
export const startService =(): Promise<void> => (isTauri ? invoke("start_service") : Promise.resolve());
/** Start the daemon for now, without a login entry. */
export const runDaemon = (): Promise<void> => (isTauri ? invoke("run_daemon") : Promise.resolve());
/** Remove the background service. It also stops the daemon. */
export const removeService = (): Promise<void> => (isTauri ? invoke("remove_service") : mockCall({ type: "remove_service" }).then(() => undefined));
/** The App section of Settings: tray, login entries and close button. */
export const appPrefs = (): Promise<AppPrefs> => (isTauri ? invoke("app_prefs") : mockCall({ type: "app_prefs" }).then((r) => r["prefs"] as AppPrefs));
/** Save the app preferences. The tray icon changes at once. */
export const setAppPrefs = (prefs: Pick<AppPrefs, "show_tray" | "start_hidden" | "close_to_tray">): Promise<void> =>
  isTauri ? invoke("set_app_prefs", { prefs }) : mockCall({ type: "set_app_prefs", prefs }).then(() => undefined);
/** Add or remove the login entry of the desktop app. */
export const setOpenAtLogin = (on: boolean): Promise<void> => (isTauri ? invoke("set_open_at_login", { on }) : mockCall({ type: "set_open_at_login", on }).then(() => undefined));
/** Paired clients that are not Full (CLI and desktop manage their own tokens). */
export const listMcpClients = async (): Promise<McpClient[]> =>
  (await call<{ clients: McpClient[] }>({ type: "list_clients" })).clients.filter((c) => !c.capabilities.includes("full"));
export const unpairMcpClient = async (id: string): Promise<void> => {
  await call({ type: "unpair", id });
};
/** AI tools that Warden can connect to its MCP server, installed ones first. */
export const mcpSetupList = (): Promise<AiClient[]> => (isTauri ? invoke("mcp_setup_list") : mockCall({ type: "mcp_setup_list" }).then((r) => r["clients"] as AiClient[]));
/** Add the Warden MCP server to the given clients. One result per client. */
export const mcpSetupConnect = (ids: string[]): Promise<ConnectResult[]> =>
  isTauri ? invoke("mcp_setup_connect", { ids }) : mockCall({ type: "mcp_setup_connect", ids }).then((r) => r["results"] as ConnectResult[]);
/** Remove the Warden entry from one client and unpair it. */
export const mcpSetupRemove = (id: string): Promise<void> =>
  isTauri ? invoke("mcp_setup_remove", { id }) : mockCall({ type: "mcp_setup_remove", id }).then(() => undefined);
export const listDevices =async (): Promise<Device[]> => (await call<{ devices: Device[] }>({ type: "list_devices" })).devices;
/** True when the Store build shall ask for a rating now. It asks once per version. */
export const reviewDue = (): Promise<boolean> => (isTauri ? invoke("review_due") : Promise.resolve(false));
export const openStoreReview = (): Promise<void> => (isTauri ? invoke("open_store_review") : Promise.resolve());
export const openUrl = (url: string): Promise<void> => {
  if (isTauri) return invoke("open_url", { url });
  window.open(url, "_blank", "noopener");
  return Promise.resolve();
};

export async function listen(event: string, cb: (payload: any) => void): Promise<void> {
  if (isTauri) await window.__TAURI__!.event.listen(event, (e) => cb(e.payload));
}

/** The provider catalog: the newer of the bundled and the fetched copy. */
export const providerCatalog = (): Promise<Catalog> => (isTauri ? invoke("provider_catalog") : Promise.resolve(BUNDLED_CATALOG));
/** Fetch the newest provider catalog from GitHub. */
export const updateProviderCatalog = (): Promise<{ old: string; new: string }> =>
  isTauri ? invoke("provider_catalog_update") : Promise.resolve({ old: BUNDLED_CATALOG.updated, new: BUNDLED_CATALOG.updated });
