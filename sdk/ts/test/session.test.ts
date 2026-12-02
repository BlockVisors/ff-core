// H-2 parity: the exit-session challenge digest matches ff_auth::account, and the client refuses
// a challenge it did not expect before any wallet signs (sdk/golden/vectors.json).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1";
import { accountChallengeDigest, checkAccountChallenge, eip191, fromHex, recover, toHex } from "../src/index.ts";

const v = JSON.parse(readFileSync(new URL("../../golden/vectors.json", import.meta.url), "utf8")).account_session;

test("account-session digest matches Rust and the signature recovers to the account", () => {
  const d = accountChallengeDigest(BigInt(v.chain_id), v.origin, fromHex(v.account), fromHex(v.nonce), BigInt(v.expires_s));
  assert.equal(toHex(d), v.digest);
  assert.equal(toHex(eip191(d)), v.eip191);
  const s = secp256k1.sign(eip191(d), fromHex(v.secret), { lowS: true });
  const sig = new Uint8Array([...s.toCompactRawBytes(), 27 + s.recovery]);
  assert.equal(toHex(recover(eip191(d), sig)!), v.account);
});

test("the client refuses a challenge it did not expect", () => {
  const c = { account: v.account, nonce: v.nonce, expires_s: v.expires_s, chain_id: v.chain_id, origin: v.origin, digest: v.digest };
  const expect = { account: fromHex(v.account), chainId: BigInt(v.chain_id), origin: v.origin, nowS: BigInt(v.expires_s) - 10n };
  assert.equal(toHex(checkAccountChallenge(c, expect)), v.digest);
  assert.throws(() => checkAccountChallenge({ ...c, digest: "0x" + "11".repeat(32) }, expect), /does not match/);
  assert.throws(() => checkAccountChallenge({ ...c, origin: "https://evil.example" }, expect), /origin/);
  assert.throws(() => checkAccountChallenge({ ...c, chain_id: 1 }, expect), /chain/);
  const other = fromHex(v.account);
  other[0]! ^= 1;
  assert.throws(() => checkAccountChallenge(c, { ...expect, account: other }), /another account/);
  assert.throws(() => checkAccountChallenge(c, { ...expect, nowS: BigInt(v.expires_s) + 1n }), /expired/);
});
