import { test } from "node:test";
import assert from "node:assert/strict";
import { CATALOG } from "./catalog.gen.js";
import { entryOf, fieldDefault, fieldsToSend, joinValue, missingFields, needsTyping, oldHostLosesFields, splitValue, typeId, valueParts } from "./entry.js";

// Synthetic fixtures only.
const ID = "AKIAIOSFODNN7EXAMPLE";
const SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

test("an unknown provider becomes Other site", () => {
  assert.equal(typeId("other"), "manual");
  assert.equal(typeId("gitlab"), "gitlab");
  assert.equal(entryOf("other")?.label, "Other site");
});

test("each type has value inputs", () => {
  for (const p of CATALOG.providers) assert.ok(valueParts(p.id).length >= 1, p.id);
  assert.equal(valueParts("aws").length, 2);
  assert.equal(valueParts("gcp-service-account")[0]?.multiline, true);
  assert.equal(valueParts("github")[0]?.secret, true);
});

test("aws value goes to two inputs and back", () => {
  assert.deepEqual(splitValue("aws", `${ID}:${SECRET}`), [ID, SECRET]);
  assert.deepEqual(splitValue("aws", ID), [ID, ""]);
  assert.deepEqual(splitValue("aws", SECRET), ["", SECRET]);
  assert.equal(joinValue([` ${ID} `, SECRET]), `${ID}:${SECRET}`);
  assert.equal(joinValue([ID, " "]), "");
  assert.deepEqual(splitValue("github", "a:b"), ["a:b"]);
});

test("a value with the wrong shape needs typing", () => {
  assert.equal(needsTyping("aws", ID), true);
  assert.equal(needsTyping("aws", `${ID}:${SECRET}`), false);
  assert.equal(needsTyping("gcp-service-account", "abc"), true);
  assert.equal(needsTyping("gcp-service-account", '{"type":"service_account"}'), false);
  assert.equal(needsTyping("github", "abc"), false);
});

test("gitlab server: the page for a found token, gitlab.com for a typed one elsewhere", () => {
  assert.equal(fieldDefault("gitlab", "base_url", "https://git.example.com", false), "https://git.example.com/api/v4");
  assert.equal(fieldDefault("gitlab", "base_url", "https://gitlab.example.com", true), "https://gitlab.example.com/api/v4");
  assert.equal(fieldDefault("gitlab", "base_url", "https://docs.example.com", true), "");
  assert.equal(fieldDefault("gitlab", "base_url", "https://gitlab.com", false), "");
  assert.equal(fieldDefault("gitlab", "base_url", "https://docs.gitlab.com", true), "");
  assert.deepEqual(fieldsToSend("gitlab", {}, "https://docs.gitlab.com"), { base_url: "https://gitlab.com/api/v4" });
  assert.equal(fieldDefault("openai", "project_id", "https://platform.openai.com", false), "");
  assert.deepEqual(fieldsToSend("gitlab", {}, "https://docs.example.com"), { base_url: "https://gitlab.com/api/v4" });
  assert.deepEqual(fieldsToSend("gitlab", {}, "https://gitlab.com"), {});
});

test("fields: only the fields of the type, and the missing ones", () => {
  const f = fieldsToSend("azure-entra", { tenant_id: " t ", client_id: "", base_url: "x" }, "https://entra.microsoft.com");
  assert.deepEqual(f, { tenant_id: "t" });
  assert.deepEqual(missingFields("azure-entra", f).map((x) => x.key), ["client_id", "object_id"]);
  assert.deepEqual(missingFields("gitlab", {}), []);
});

test("an old app must not send a token to the wrong server", () => {
  const page = "https://docs.example.com";
  assert.equal(oldHostLosesFields({}, page), false);
  assert.equal(oldHostLosesFields({ base_url: `${page}/api/v4` }, page), false);
  assert.equal(oldHostLosesFields({ base_url: "https://gitlab.com/api/v4" }, page), true);
  assert.equal(oldHostLosesFields({ base_url: "https://gitlab.com/api/v4" }, "https://gitlab.com"), false);
  assert.equal(oldHostLosesFields({ tenant_id: "t" }, "https://entra.microsoft.com"), true);
});
