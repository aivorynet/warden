import { test } from "node:test";
import assert from "node:assert/strict";
import { DRAFT_TTL_MS, DraftStore, type Draft } from "./draft.js";

const D: Draft = { type: "azure-entra", current: null, parts: ["fixture"], name: "n", autoName: "n", expires: "", edited: [["azure-entra.tenant_id", "t"]] };

test("a draft stays with its origin and goes after a clear", () => {
  const s = new DraftStore();
  s.put("https://a.example", D, 0);
  assert.deepEqual(s.get("https://a.example", 1), D);
  assert.equal(s.get("https://b.example", 1), null);
  s.clear("https://a.example");
  assert.equal(s.get("https://a.example", 1), null);
});

test("a draft expires, and a change extends it", () => {
  const s = new DraftStore();
  s.put("https://a.example", D, 0);
  s.put("https://a.example", D, 1000);
  assert.equal(s.purge(DRAFT_TTL_MS), true);
  assert.equal(s.get("https://a.example", DRAFT_TTL_MS + 1000), null);
  assert.equal(s.purge(DRAFT_TTL_MS + 1000), false);
});
