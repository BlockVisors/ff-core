// DA mode 1 parity: the path the Rust node API served (sdk/golden/exit-path.json, written by
// crates/ff-console-api/tests/api.rs) parses, verifies and becomes a claim here.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { claimFromPath, exitNullifier, parseExitPath, toHex, verifyExitPath } from "../src/index.ts";

const served = JSON.parse(readFileSync(new URL("../../golden/exit-path.json", import.meta.url), "utf8"));

test("served exit path verifies and builds a claim", () => {
  const p = parseExitPath(served);
  assert.ok(verifyExitPath(p));
  assert.equal(toHex(p.exitRoot), served.exit_root);
  const c = claimFromPath(p, 7n);
  assert.equal(toHex(c.nullifier), toHex(exitNullifier(p.entry.account, p.entry.token, p.entry.domain, 7n)));
  assert.equal(c.entry.available, BigInt(served.entry.available));
});

test("tampered paths are refused", () => {
  const richer = { ...served, entry: { ...served.entry, available: (BigInt(served.entry.available) + 1n).toString() } };
  assert.ok(!verifyExitPath(parseExitPath(richer)));
  assert.throws(() => claimFromPath(parseExitPath(richer), 7n), /proof mismatch/);
  const proof = [...served.proof];
  proof[0] = "0x" + "00".repeat(32);
  assert.ok(!verifyExitPath(parseExitPath({ ...served, proof })));
  assert.throws(() => parseExitPath({ ...served, finality: "LOCALLY_FINAL" }), /GLOBALLY_FINAL/);
  assert.throws(() => parseExitPath({ ...served, exit_root: "0x12" }), /exit_root/);
});
