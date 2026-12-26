// Manual entry: the inputs of each token type and the fields that go with it. Pure functions, no browser APIs.

import { CATALOG, type CatalogEntry, type CatalogField } from "./catalog.gen.js";
import type { Provider } from "./detect.js";

const GITLAB_SERVER = "https://gitlab.com/api/v4";

/** One input for the token value. */
export interface ValuePart {
  label: string;
  placeholder: string;
  /** Hide the typed text. */
  secret: boolean;
  /** The value has line breaks (a key file). */
  multiline: boolean;
}

/** The catalog id for the type list. A page with no known provider is "Other site". */
export function typeId(provider: Provider): string {
  return CATALOG.providers.some((p) => p.id === provider) ? provider : "manual";
}

/** The catalog entry of a type. */
export function entryOf(id: string): CatalogEntry | undefined {
  return CATALOG.providers.find((p) => p.id === typeId(id));
}

/** The inputs for the token value of a type. AWS needs two, a key file needs a text box. */
export function valueParts(id: string): ValuePart[] {
  if (id === "aws") {
    return [
      { label: "Access key ID", placeholder: "AKIA...", secret: false, multiline: false },
      { label: "Secret access key", placeholder: "", secret: true, multiline: false },
    ];
  }
  if (entryOf(id)?.multiline) {
    return [{ label: "Key file (JSON)", placeholder: "Paste the whole file", secret: false, multiline: true }];
  }
  return [{ label: "Token", placeholder: "Type or paste the token", secret: true, multiline: false }];
}

/** Spread a value over the inputs of a type. */
export function splitValue(id: string, value: string): string[] {
  if (id !== "aws") return [value];
  const i = value.indexOf(":");
  if (i >= 0) return [value.slice(0, i), value.slice(i + 1)];
  return /^A[KS]IA[0-9A-Z]{16}$/.test(value) ? [value, ""] : ["", value];
}

/** Join the inputs to the value that Warden stores. Returns "" while an input is empty. */
export function joinValue(parts: string[]): string {
  const p = parts.map((x) => x.trim());
  return p.every(Boolean) ? p.join(":") : "";
}

/** The value found on the page does not have the shape of this type, so the user must complete it. */
export function needsTyping(id: string, value: string): boolean {
  if (id === "aws") return !joinValue(splitValue(id, value));
  return !!entryOf(id)?.multiline && !value.trim().startsWith("{");
}

/** The GitLab server that the daemon takes from the page origin without a field, or "" for gitlab.com. */
function daemonServer(origin: string): string {
  const u = new URL(origin);
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  return u.hostname !== "gitlab.com" && (u.protocol === "https:" || local) ? `${u.origin}/api/v4` : "";
}

/** The GitLab server that the page can be. A page of gitlab.com (docs, about) is not a server. */
function pageServer(origin: string): string {
  return new URL(origin).hostname.endsWith(".gitlab.com") ? "" : daemonServer(origin);
}

/**
 * The start value of a field. A token that comes from the page belongs to that server. A typed
 * token can belong to any server, so the page counts only when its name says GitLab.
 */
export function fieldDefault(id: string, key: string, origin: string, typed: boolean): string {
  if (id !== "gitlab" || key !== "base_url") return "";
  return !typed || new URL(origin).hostname.includes("gitlab") ? pageServer(origin) : "";
}

/** The fields to send. An empty GitLab server means gitlab.com, never the current page. */
export function fieldsToSend(id: string, values: Record<string, string>, origin: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of entryOf(id)?.fields ?? []) {
    const v = (values[f.key] ?? "").trim();
    if (v) out[f.key] = v;
  }
  if (id === "gitlab" && !out["base_url"] && daemonServer(origin)) out["base_url"] = GITLAB_SERVER;
  return out;
}

/** The required fields that are still empty. The token then waits in the inbox. */
export function missingFields(id: string, fields: Record<string, string>): CatalogField[] {
  return (entryOf(id)?.fields ?? []).filter((f) => f.required && !fields[f.key]);
}

/**
 * An older Warden app ignores the fields and takes the GitLab server from the page. Return true
 * when that changes where the token goes or loses what the user typed.
 */
export function oldHostLosesFields(fields: Record<string, string>, origin: string): boolean {
  const server = daemonServer(origin) || GITLAB_SERVER;
  return Object.entries(fields).some(([k, v]) => k !== "base_url" || v !== server);
}
