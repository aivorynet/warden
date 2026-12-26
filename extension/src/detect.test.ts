import { test } from "node:test";
import assert from "node:assert/strict";
import { preferKnown, defaultLabel, siteLabel, detectSelection, detectTokens, maskPair, maskValue, providerFromHost } from "./detect.js";

// Synthetic fixtures only. None of these is a real token.
const GL = "glpat-" + "Ab3dE6gH9jK2mN5pQ7xZ";
const OAI = "sk-proj-" + "Zx9Qw3Er7Ty1Ui5Op2As4Df6Gh8Jk0Lq";
const OAI_ADMIN = "sk-admin-" + "Zx9Qw3Er7Ty1Ui5Op2As4Df6Gh8Jk0Lq";
const OAI_OLD = "sk-" + "Zx9Qw3Er7Ty1Ui5Op2As4Df6Gh8Jk0Lq";
const GHP = "ghp_" + "aB3dE6gH9jK2mN5pQ7xZ1cV4bN8mL0qW2eRt";
const GHPAT = "github_pat_" + "11ABCDEFG0aB3dE6gH9jK2_mN5pQ7xZ1cV4bN8mL0qW2eRtYuIoPaSdFgHjKlZxCvBn";
const AKIA = "AKIA" + "IOSFODNN7EXAMPLE";
const AWS_SECRET = "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEXAMPLEKEY";
const CF = "aB3dE6gH9jK2mN5pQ7xZ1cV4bN8mL0qW2eRt_-Yu";

test("gitlab token", () => {
  const r = detectTokens(`Your token: ${GL} copy it`, "gitlab.com");
  assert.equal(r.length, 1);
  assert.equal(r[0]?.provider, "gitlab");
  assert.equal(r[0]?.value, GL);
});

test("gitlab token with version and checksum parts", () => {
  const gl = GL + "Zx9Qw3Er7Ty1" + ".01." + "1a2b3c4d5";
  const r = detectTokens(`Your token: ${gl}. Copy it`, "gitlab.com");
  assert.equal(r.length, 1);
  assert.equal(r[0]?.value, gl);
  // A sentence period after an old-style token is not part of it.
  assert.equal(detectTokens(`Token ${GL}.`, "gitlab.com")[0]?.value, GL);
});

test("openai variants", () => {
  for (const k of [OAI, OAI_ADMIN, OAI_OLD]) {
    const r = detectTokens(`key=${k}`, "platform.openai.com");
    assert.equal(r.length, 1, k);
    assert.equal(r[0]?.provider, "openai");
    assert.equal(r[0]?.value, k);
  }
});

test("github tokens", () => {
  assert.equal(detectTokens(GHP, "github.com")[0]?.provider, "github");
  assert.equal(detectTokens(GHPAT, "github.com")[0]?.value, GHPAT);
});

test("aws pair and lone id", () => {
  const pair = detectTokens(`Access key ID ${AKIA}\nSecret access key ${AWS_SECRET}`, "console.aws.amazon.com");
  assert.equal(pair.length, 1);
  assert.equal(pair[0]?.value, `${AKIA}:${AWS_SECRET}`);
  const lone = detectTokens(`id ${AKIA}`, "console.aws.amazon.com");
  assert.equal(lone[0]?.value, AKIA);
  assert.match(lone[0]?.kind ?? "", /secret not found/);
});

test("cloudflare 40-char token only on dash.cloudflare.com", () => {
  assert.equal(CF.length, 40);
  const on = detectTokens(`token ${CF}`, "dash.cloudflare.com");
  assert.equal(on[0]?.provider, "cloudflare");
  const off = detectTokens(`token ${CF}`, "example.com");
  assert.ok(off.every((c) => c.provider !== "cloudflare"));
});

test("generic high-entropy fallback", () => {
  const v = "q8Zr2Lm9XvB4nT7yKc1WpS6dHj3GfA5e";
  const r = detectTokens(`secret ${v}`, "example.com");
  assert.equal(r[0]?.value, v);
  assert.equal(r[0]?.provider, "other");
});

test("no false positives on plain text, hex hash, long word, url", () => {
  const text = [
    "The quick brown fox jumps over the lazy dog and keeps running far away",
    "d41d8cd98f00b204e9800998ecf8427e",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "https://example.com/some/long/path/segment/that/goes-on-and-on-forever",
    "internationalization_and_localization_support_module",
  ].join("\n");
  assert.deepEqual(detectTokens(text, "example.com"), []);
});

test("duplicates collapse", () => {
  assert.equal(detectTokens(`${GL} ${GL}`, "gitlab.com").length, 1);
});

test("selection falls back to the selected word", () => {
  assert.equal(detectSelection("  hunter2hunter2  ", "example.com")[0]?.value, "hunter2hunter2");
  assert.deepEqual(detectSelection("two words here", "example.com"), []);
  assert.equal(detectSelection(GL, "gitlab.com")[0]?.provider, "gitlab");
});

test("mask shows prefix, first 4 and last 4 only", () => {
  const m = maskValue(GL);
  assert.ok(m.startsWith("glpat-" + GL.slice(6, 10)));
  assert.ok(m.endsWith(GL.slice(-4)));
  assert.ok(!m.includes(GL.slice(8, 16)));
  assert.equal(maskValue(OAI_ADMIN).startsWith("sk-admin-"), true);
});

test("mask hides short values and never leaks the middle", () => {
  assert.ok(!maskValue("abcd1234").includes("abcd"));
  const v = "x".repeat(10) + "SECRETMIDDLE" + "y".repeat(10) + "7Qx2";
  const m = maskValue(v);
  assert.ok(m.startsWith("xxxx") && m.endsWith("7Qx2"));
  assert.ok(!m.includes("SECRET"));
});

test("pair mask", () => {
  const m = maskPair(`${AKIA}:${AWS_SECRET}`);
  assert.ok(m.endsWith(AWS_SECRET.slice(-4)));
  assert.ok(m.includes(":" + AWS_SECRET.slice(0, 4)));
  assert.ok(!m.includes(AWS_SECRET.slice(4, 20)));
});

test("provider hints", () => {
  assert.equal(providerFromHost("gitlab.com"), "gitlab");
  assert.equal(providerFromHost("evilgitlab.com"), "other");
  assert.equal(providerFromHost("dash.cloudflare.com"), "cloudflare");
  assert.equal(providerFromHost("platform.openai.com"), "openai");
  assert.equal(defaultLabel("gitlab"), "gitlab-token");
  assert.equal(defaultLabel("other"), "token");
  assert.equal(defaultLabel("manual", "id.atlassian.com"), "atlassian-token");
  assert.equal(defaultLabel("other", "id.atlassian.com"), "atlassian-token");
  assert.equal(defaultLabel("other", "github.com"), "github-token");
  assert.equal(defaultLabel("other", "accounts.hetzner.com"), "hetzner-token");
  assert.equal(defaultLabel("gitlab", "gitlab.ilscipio.com"), "gitlab-token");
  assert.equal(siteLabel("www.example.co.uk"), "example");
  assert.equal(siteLabel("localhost"), "localhost");
});

test("preferKnown drops generic candidates when a known format exists", () => {
  const known = { value: "github_pat_x", provider: "github" as const, kind: "GitHub fine-grained token" };
  const gen = { value: "abc", provider: "other" as const, kind: "High-entropy string" };
  assert.deepEqual(preferKnown([gen, known, gen]), [known]);
  assert.deepEqual(preferKnown([gen, gen]), [gen, gen]);
});

const ANT = "sk-ant-api03-" + "aB3dE6gH9j".repeat(9) + "aB3" + "AA";
const HF = "hf_" + "aBcDeFgHiJ".repeat(3) + "aBcD";
const PPLX = "pplx-" + "aB3dE6gH9j".repeat(4) + "aB3dE6gH";
const ENTRA = "abc8Q~" + "aB3dE6gH9j".repeat(3) + "aB3d";

test("catalog: anthropic key beats bare sk-", () => {
  const r = detectTokens(`key ${ANT} end`, "console.anthropic.com");
  assert.equal(r[0]?.provider, "anthropic");
  assert.equal(r[0]?.value, ANT);
  assert.equal(detectTokens(`key ${ANT}`, "example.com")[0]?.provider, "anthropic");
});

test("catalog: hugging face, perplexity, entra", () => {
  assert.equal(detectTokens(`t ${HF} t`, "huggingface.co")[0]?.provider, "huggingface");
  assert.equal(detectTokens(`t ${PPLX} t`, "www.perplexity.ai")[0]?.provider, "perplexity");
  const e = detectTokens(`secret ${ENTRA} x`, "portal.azure.com");
  assert.equal(e[0]?.provider, "azure-entra");
  assert.equal(e[0]?.value, ENTRA);
});

test("catalog: bare sk- needs an OpenAI host", () => {
  assert.notEqual(detectTokens(`k ${OAI_OLD} k`, "example.com")[0]?.provider, "openai");
  assert.equal(detectTokens(`k ${OAI_OLD} k`, "platform.openai.com")[0]?.provider, "openai");
});

test("catalog: providerFromHost and labels", () => {
  assert.equal(providerFromHost("openrouter.ai"), "openrouter");
  assert.equal(providerFromHost("console.groq.com"), "groq");
  assert.equal(providerFromHost("portal.azure.com"), "azure-entra");
  assert.equal(defaultLabel("groq"), "groq-token");
});
