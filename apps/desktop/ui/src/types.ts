export type Policy = { auto_rotate: boolean; interval: number | null; lead_time: number; grace: number };
export type Sink = { type: string; [k: string]: unknown };
export type McpPolicy = { allowed_hosts: string[]; header_name: string; header_template: string; run_with_secret: boolean };
export type ItemKind = { type: "admin" } | { type: "derived"; parent: string };
export type ProviderKind = "git_lab" | "aws_iam" | "cloudflare" | "open_ai" | "command" | "manual" | "http";
export type Provider = { kind: ProviderKind; config: Record<string, unknown> };

export type Item = {
  id: string; name: string; slug: string; kind: ItemKind; provider: Provider;
  provider_token_id: string | null; expires_at: string | null; created_at: string;
  rotated_at: string | null; policy: Policy; sinks: Sink[]; mcp: McpPolicy; tags: string[];
  /** The last write result of each place, in the order of `sinks`. A missing entry means no result yet. */
  sink_status?: SinkStatus[];
};
/** The last write result of one place. */
export type SinkStatus = { last_written_at: string | null; last_error: string | null };
export type Summary = {
  id: string; name: string; provider: ProviderKind; catalog?: string | null; kind: ItemKind; expires_at: string | null;
  next_rotation: string | null; sink_count: number; auto_rotate: boolean;
  status: "healthy" | "due" | "rotating" | "failed" | "reminder"; last_error: string | null; next_retry: string | null;
};
export type Draft = {
  name: string; slug: string; kind: ItemKind; provider: Provider; expires_at: string | null;
  policy: Policy; sinks: Sink[]; mcp: McpPolicy; tags: string[];
};
export type Status = { version: string; locked: boolean; device_id: string; item_count: number; inbox_count: number; secret_key_stored?: boolean };
export type InboxEntry = { id: string; origin: string; label: string; captured_at: string; provider_hint?: string | null; expires_at?: string | null; fields?: Record<string, string> };
export type Coffee = { paid_year: number | null; reminder_due: boolean; link: string; pledged: boolean; ticket: string; price_label: string };
export type Audit = { at: string; device: string; item: string | null; action: string; detail: string };
/** Preferences of the desktop app on this computer, and the two login entries. */
export type AppPrefs = { show_tray: boolean; start_hidden: boolean; close_to_tray: boolean; open_at_login: boolean; service_installed: boolean };
export type Settings = { default_interval: number; coffee_reminder: boolean; keychain_cache: boolean; quick_unlock: boolean };
export type McpClient = { id: string; name: string; capabilities: string[]; paired_at: string };
export type AiClient = { id: string; name: string; installed: boolean; connected: boolean; config: string };
export type ConnectResult = { id: string; ok: boolean; message: string };
export type Device ={ id: string; name: string; is_rotator_for: number; last_seen: string | null };
export type Kit = { secret_key: string; vault: string; device: string; ticket: string };
export type AppState = { daemon_up: boolean; vault_exists: boolean; status: Status | null; error: string | null; computer_name?: string };

export type StampName = "HEALTHY" | "DUE" | "ROTATING" | "FAILED" | "REMINDER";

/** What Warden can do with a provider's tokens. */
export type CatalogLevel = "rotates" | "checks" | "reminder";
export type CatalogField = { key: string; label: string; placeholder: string | null; required: boolean };
/** One provider of the catalog (`catalog/providers.yaml`). */
export type CatalogEntry = {
  id: string; label: string; group: "cloud" | "code" | "ai" | "other"; engine: string; kind: ProviderKind; level: CatalogLevel; admin_rotates: boolean; derived_creates: boolean;
  hosts: string[]; token_page: string | null; note: string | null; fields: CatalogField[];
  tokens: { name: string; pattern: string; unique: boolean; prefix: string | null }[]; docs: string[];
  sends_to: string[]; multiline: boolean;
};
export type Catalog = { schema: number; updated: string; providers: CatalogEntry[] };

export const DAY = 86400;
