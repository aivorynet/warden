// Token detectors and masking. Pure functions, no browser APIs.

import { CATALOG } from "./catalog.gen.js";

/** A catalog id, or "other". */
export type Provider = string;

export interface Candidate {
  /** The token text. Keep it in memory only. */
  value: string;
  provider: Provider;
  /** Short kind, for example "GitLab personal access token". */
  kind: string;
}

const MAX_TEXT = 2_000_000;
const NOT_TOKEN_CHAR = "[A-Za-z0-9_-]";

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const hostIs = (h: string, d: string) => h === d || h.endsWith(`.${d}`);

/** Map a page host name to a catalog id. Returns "other" when no entry matches. */
export function providerFromHost(hostname: string): Provider {
  const h = hostname.toLowerCase();
  return CATALOG.providers.find((p) => p.hosts.some((d) => hostIs(h, d)))?.id ?? "other";
}

interface Rule {
  id: string;
  kind: string;
  re: RegExp;
  unique: boolean;
  prefixLen: number;
  hosts: string[];
}

// Longer prefixes first, so "sk-ant-api03-" wins over a bare "sk-". Rules with no prefix come last.
const RULES: Rule[] = CATALOG.providers
  .filter((p) => p.id !== "aws")
  .flatMap((p) =>
    p.tokens.map((t) => ({
      id: p.id,
      kind: t.name,
      re: new RegExp(`(?<!${NOT_TOKEN_CHAR})(?:${t.pattern})(?!${NOT_TOKEN_CHAR})`, "g"),
      unique: t.unique,
      prefixLen: t.prefix?.length ?? 0,
      hosts: p.hosts,
    })),
  )
  .sort((x, y) => y.prefixLen - x.prefixLen);

const KNOWN_PREFIXES = [
  ...new Set(CATALOG.providers.flatMap((p) => p.tokens.map((t) => t.prefix).filter((x): x is string => !!x))),
].sort((a, b) => b.length - a.length);

/**
 * Mask a value. Show a known prefix and the last 4 characters.
 * A value shorter than 12 characters shows only bullets.
 */
export function maskValue(value: string): string {
  if (value.length < 12) return "•".repeat(Math.max(value.length, 4));
  const prefix = KNOWN_PREFIXES.find((p) => value.startsWith(p) && value.length >= p.length + 8) ?? "";
  // Show 4 characters after the prefix when 16 or more remain, so the user can match both ends.
  const head = value.length - prefix.length >= 16 ? value.slice(0, prefix.length + 4) : prefix;
  const middle = value.length - head.length - 4;
  return `${head}${"•".repeat(Math.min(middle, 12))}${value.slice(-4)}`;
}

/** Mask an AWS pair "ACCESS:SECRET". Show both ends of the key ID and 4 characters at each end of the secret. */
export function maskPair(value: string): string {
  const i = value.indexOf(":");
  if (i < 0) return maskValue(value);
  const id = value.slice(0, i);
  const secret = value.slice(i + 1);
  return `${id.slice(0, 8)}••••${id.slice(-4)}:${secret.slice(0, 4)}${"•".repeat(8)}${secret.slice(-4)}`;
}

function classes(s: string): number {
  return [/[a-z]/, /[A-Z]/, /[0-9]/].filter((r) => r.test(s)).length;
}

function matches(text: string, re: RegExp): string[] {
  return [...text.matchAll(re)].map((m) => m[0]);
}

function findAws(text: string): Candidate[] {
  const out: Candidate[] = [];
  const idRe = new RegExp(`(?<!${NOT_TOKEN_CHAR})AKIA[0-9A-Z]{16}(?!${NOT_TOKEN_CHAR})`, "g");
  for (const m of text.matchAll(idRe)) {
    const id = m[0];
    const at = m.index ?? 0;
    const near = text.slice(Math.max(0, at - 400), at + 400);
    const secret = matches(near, /(?<![A-Za-z0-9/+=])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/g).find(
      (s) => classes(s) >= 2 && entropy(s) >= 4.0,
    );
    if (secret) out.push({ value: `${id}:${secret}`, provider: "aws", kind: "AWS access key and secret" });
    else out.push({ value: id, provider: "aws", kind: "AWS access key ID (secret not found)" });
  }
  return out;
}

/**
 * Find token-shaped strings in `text`. `hostname` comes from the browser, never from the page.
 */
export function detectTokens(text: string, hostname: string): Candidate[] {
  const t = text.slice(0, MAX_TEXT);
  const found: Candidate[] = [];
  const host = hostname.toLowerCase();
  for (const r of RULES) {
    if (!r.unique && !r.hosts.some((d) => hostIs(host, d))) continue;
    for (const value of matches(t, r.re)) {
      if (r.id === "cloudflare" && !(classes(value) >= 2 && entropy(value) >= 3.5 && !value.includes("--"))) continue;
      found.push({ value, provider: r.id, kind: r.kind });
    }
  }
  found.push(...findAws(t));

  const known = found.map((c) => c.value);
  const genericRe = /(?<![A-Za-z0-9_\-+/=.:])[A-Za-z0-9_\-+/=]{32,256}(?![A-Za-z0-9_\-+/=.])/g;
  for (const value of matches(t, genericRe)) {
    if (known.some((k) => k.includes(value) || value.includes(k))) continue;
    if (/^[0-9a-fA-F]+$/.test(value)) continue;
    if (classes(value) < 2 || entropy(value) < 4.2) continue;
    found.push({ value, provider: providerFromHost(host), kind: "High-entropy string" });
  }

  const seen = new Set<string>();
  return found.filter((c) => !seen.has(c.value) && seen.add(c.value));
}

/**
 * Candidates for text that the user selected. A selection with no known pattern still counts
 * as one "selection" candidate, because the user chose it.
 */
export function detectSelection(selection: string, hostname: string): Candidate[] {
  const hits = detectTokens(selection, hostname);
  if (hits.length > 0) return hits;
  const v = selection.trim();
  if (v.length >= 8 && v.length <= 512 && !/\s/.test(v)) {
    return [{ value: v, provider: providerFromHost(hostname), kind: "Selected text" }];
  }
  return [];
}

const TWO_PART_SLD = new Set(["co", "com", "org", "net", "gov", "ac", "edu"]);

/** The registrable label of a hostname: "id.atlassian.com" gives "atlassian", "a.b.co.uk" gives "b". */
export function siteLabel(hostname: string): string | null {
  const parts = hostname.toLowerCase().replace(/\.$/, "").split(".").filter(Boolean);
  if (parts.length < 2 || /^\d+(\.\d+){3}$/.test(hostname)) return parts.length === 1 && parts[0] ? parts[0] : null;
  const tld = parts[parts.length - 1] ?? "";
  const sld = parts[parts.length - 2] ?? "";
  const twoPart = tld.length === 2 && TWO_PART_SLD.has(sld) && parts.length >= 3;
  const label = twoPart ? parts[parts.length - 3] : sld;
  return label ? label.replace(/[^a-z0-9-]/g, "") || null : null;
}

/** Default item name. A known provider names it. Otherwise the site does. */
export function defaultLabel(provider: Provider, hostname?: string): string {
  if (provider !== "other" && provider !== "manual") return `${provider}-token`;
  const site = hostname ? siteLabel(hostname) : null;
  return site ? `${site}-token` : "token";
}

/** Keep only the candidates with a known format. Keep all of them when none has one. */
export function preferKnown(cands: Candidate[]): Candidate[] {
  const known = cands.filter((c) => c.kind !== "High-entropy string");
  return known.length > 0 ? known : cands;
}
