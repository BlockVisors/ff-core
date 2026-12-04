// Cross-language parity: every value in sdk/golden/vectors.json (written by the Rust SDK tests)
// must be reproduced here.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  ENCODED_LEN, ExitTree, buildClaim, encodeRequest, exitLeaf, exitNode, exitNullifier, fromHex, piHash, eip191,
  requestDigest, signRequest, toHex, verifyCert, verifyExitProof, verifyRequest, withdrawalUnlocked,
  addressOfPublicKey, Kind, withdrawalRequest, type ExitEntry, type PublicInputs, type Request,
} from "../src/index.ts";

const v = JSON.parse(readFileSync(new URL("../../golden/vectors.json", import.meta.url), "utf8"));

test("requests: encoding, digest, ed25519 signature", () => {
  for (const x of v.requests) {
    const r: Request = {
      traderHandle: x.request.trader_handle,
      nonce: BigInt(x.request.nonce),
      marketId: x.request.market_id,
      side: x.request.side,
      orderType: x.request.order_type,
      kind: x.request.kind,
      priceTicks: BigInt(x.request.price_ticks),
      qty: BigInt(x.request.qty),
      clientRef: BigInt(x.request.client_ref),
      expiresAtNs: BigInt(x.request.expires_at_ns),
    };
    assert.equal(toHex(encodeRequest(r)), x.encoded);
    assert.equal(toHex(requestDigest(r)), x.digest);
    const s = signRequest(r, fromHex(x.seed));
    assert.equal(toHex(s.pubkey), x.pubkey);
    assert.equal(toHex(s.signature), x.signature);
    assert.ok(verifyRequest(s));
    const tampered = { ...s, request: { ...r, qty: r.qty + 1n } };
    assert.ok(!verifyRequest(tampered));
    // The expiry is signed: extending it invalidates the signature.
    const extended = { ...s, request: { ...r, expiresAtNs: r.expiresAtNs + 1n } };
    assert.ok(!verifyRequest(extended));
    assert.equal(encodeRequest(r).length, ENCODED_LEN);
  }
});

const entries: ExitEntry[] = v.exit.entries.map((e: any) => ({
  account: fromHex(e.account),
  token: fromHex(e.token),
  domain: e.domain,
  available: BigInt(e.available),
  locked: BigInt(e.locked),
}));

test("exit tree: leaves, proofs, root, nullifiers, claims", () => {
  const tree = new ExitTree([...entries].reverse());
  assert.equal(toHex(tree.root()), v.exit.root);
  assert.equal(toHex(exitNode(exitLeaf(tree.entries[0]!), exitLeaf(tree.entries[1]!))), v.exit.node_example);
  v.exit.entries.forEach((e: any, i: number) => {
    assert.equal(toHex(exitLeaf(tree.entries[i]!)), e.leaf);
    assert.deepEqual(tree.proof(i).map(toHex), e.proof);
    assert.ok(verifyExitProof(tree.root(), fromHex(e.leaf), e.proof.map(fromHex)));
    assert.equal(toHex(exitNullifier(fromHex(e.account), fromHex(e.token), e.domain, 9n)), e.nullifier_epoch_9);
  });
  const c = buildClaim(tree, entries[3]!.account, entries[3]!.token, 1, 9n);
  assert.equal(toHex(c.nullifier), v.exit.entries[3].nullifier_epoch_9);
  assert.throws(() => buildClaim(tree, entries[3]!.account, entries[0]!.token, 1, 9n));
});

test("window: PI hash, EIP-191 digest, 2f+1 certificate", () => {
  const p = v.window.pi;
  const pi: PublicInputs = {
    chainId: BigInt(p.chain_id), verifier: fromHex(p.verifier), windowId: BigInt(p.window_id),
    firstBatchSeq: BigInt(p.first_batch_seq), lastBatchSeq: BigInt(p.last_batch_seq),
    sigmaPrev: fromHex(p.sigma_prev), sigmaNext: fromHex(p.sigma_next),
    batchChainCommitment: fromHex(p.batch_chain_commitment), depositChainHead: fromHex(p.deposit_chain_head),
    withdrawalChainHead: fromHex(p.withdrawal_chain_head), exitRoot: fromHex(p.exit_root),
    domainTotals: p.domain_totals.map(BigInt), forcedCovered: fromHex(p.forced_covered),
    forcedProcessed: BigInt(p.forced_processed),
  };
  assert.equal(toHex(piHash(pi)), v.window.pi_hash);
  assert.equal(toHex(eip191(piHash(pi))), v.window.eip191);
  const members = v.window.signers.map((s: any) => {
    const a = addressOfPublicKey(secp256k1.getPublicKey(fromHex(s.secret), false));
    assert.equal(toHex(a), s.address);
    return a;
  });
  const sigs = v.window.signers.map((s: any) => fromHex(s.signature));
  assert.equal(verifyCert(pi, sigs, members, 1), 3);
  assert.throws(() => verifyCert(pi, sigs.slice(0, 2), members, 1), /quorum/);
  assert.throws(() => verifyCert({ ...pi, windowId: 43n }, sigs, members, 1));
});

test("finality: withdrawals locked until GLOBALLY_FINAL", () => {
  const r = { receiptId: "0x01", account: 1, batchSeq: 5, finality: "LOCALLY_FINAL" as const, qcHash: "0x02" };
  assert.ok(!withdrawalUnlocked(r));
  assert.ok(withdrawalUnlocked({ ...r, finality: "GLOBALLY_FINAL", l1Tx: "0x03" }));
});

test("withdrawal requests build the Withdraw kind the Rust vectors use", () => {
  const x = v.requests.find((q: { request: { kind: number } }) => q.request.kind === Kind.Withdraw);
  assert.ok(x, "golden vectors include a withdrawal");
  const r = withdrawalRequest({
    traderHandle: x.request.trader_handle,
    nonce: BigInt(x.request.nonce),
    asset: Number(x.request.price_ticks),
    amount: BigInt(x.request.qty),
    clientRef: BigInt(x.request.client_ref),
    expiresAtNs: BigInt(x.request.expires_at_ns),
  });
  // Market, side and order type are ignored for withdrawals; the vector carries its own.
  const same = { ...r, marketId: x.request.market_id, side: x.request.side, orderType: x.request.order_type };
  assert.equal(toHex(requestDigest(same)), x.digest);
});
