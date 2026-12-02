import assert from "node:assert/strict";
import { test } from "node:test";
import { dur, int, level, ppmPct, proposalLabel, shortHash } from "./format.ts";

test("formatting", () => {
  assert.equal(shortHash("0x" + "ab".repeat(32)), "0xabab…abab");
  assert.equal(shortHash(null), "—");
  assert.equal(int(1234567), "1,234,567");
  assert.equal(ppmPct(12_340), "1.234%");
  assert.equal(ppmPct(0), "0.000%");
  assert.equal(dur(1420), "1.42s");
  assert.equal(dur(3_600_000), "1h 00m");
  assert.equal(level(10, 100), "ok");
  assert.equal(level(95, 100), "critical");
  assert.equal(proposalLabel({ Family1Profile: { tenant: 1, profile: "Strict" } }), "Threshold profile → Strict · tenant 1");
});
