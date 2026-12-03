// H-2 / A-6 parity: the exit-session EIP-712 digest matches ff_auth::account (and ethers, in
// contracts/test/AccountSession.test.js), and the client refuses a challenge it did not expect
// before any wallet signs (sdk/golden/vectors.json).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  accountChallengeDigest,
  checkAccountChallenge,
  checkSessionSignature,
  fromHex,
  sessionDomainSeparator,
  sessionStructHash,
  toHex,
} from "../src/index.ts";

const v = JSON.parse(readFileSync(new URL("../../golden/vectors.json", import.meta.url), "utf8")).account_session;
const account = fromHex(v.account);

test("account-session typed-data hashes match Rust and the signature recovers to the account", () => {
  assert.equal(toHex(sessionDomainSeparator(BigInt(v.chain_id))), v.domain_separator);
  assert.equal(toHex(sessionStructHash(v.origin, account, fromHex(v.nonce), BigInt(v.expires_s))), v.struct_hash);
  const d = accountChallengeDigest(BigInt(v.chain_id), v.origin, account, fromHex(v.nonce), BigInt(v.expires_s));
  assert.equal(toHex(d), v.digest);
  // ff:synthetic-begin: synthetic account key from the golden vector.
  const s = secp256k1.sign(d, fromHex(v.secret), { lowS: true });
  // ff:synthetic-end
  const sig = new Uint8Array([...s.toCompactRawBytes(), 27 + s.recovery]);
  assert.equal(toHex(sig), v.signature);
  assert.equal(toHex(checkSessionSignature(d, sig, account)), v.signature);
  const sig01 = sig.slice();
  sig01[64] = s.recovery;
  assert.equal(toHex(checkSessionSignature(d, sig01, account)), v.signature, "v as 0/1 is normalised");
  const other = account.slice();
  other[0]! ^= 1;
  assert.throws(() => checkSessionSignature(d, sig, other), /does not recover/);
});

test("the client refuses a challenge it did not expect and builds readable typed data", () => {
  const c = { account: v.account, nonce: v.nonce, expires_s: v.expires_s, chain_id: v.chain_id, origin: v.origin, digest: v.digest };
  const expect = { account, chainId: BigInt(v.chain_id), origin: v.origin, nowS: BigInt(v.expires_s) - 10n };
  const { typedData, digest } = checkAccountChallenge(c, expect);
  assert.equal(toHex(digest), v.digest);
  assert.equal(typedData.primaryType, "AccountSession");
  assert.deepEqual(typedData.domain, { name: "Future Flash", version: "1", chainId: String(v.chain_id) });
  assert.deepEqual(typedData.message, {
    action: "Open an exit-path session",
    origin: v.origin,
    account: v.account,
    nonce: v.nonce,
    expires: String(v.expires_s),
  });
  assert.throws(() => checkAccountChallenge({ ...c, digest: "0x" + "11".repeat(32) }, expect), /does not match/);
  assert.throws(() => checkAccountChallenge({ ...c, origin: "https://evil.example" }, expect), /origin/);
  assert.throws(() => checkAccountChallenge({ ...c, chain_id: 1 }, expect), /chain/);
  const other = account.slice();
  other[0]! ^= 1;
  assert.throws(() => checkAccountChallenge(c, { ...expect, account: other }), /another account/);
  assert.throws(() => checkAccountChallenge(c, { ...expect, nowS: BigInt(v.expires_s) + 1n }), /expired/);
});
