// Local Hardhat only (chain id 31337). Submits one proof window the nodes proposed and signed,
// with the withdrawals it pays, to the SettlementVerifier, with the LocalDevProofVerifier's
// stand-in proof (not a proof system), and writes the verifier's state after it to
// $FF_WINDOW_OUT. Input, $FF_WINDOW:
//   { "settlement": "0x…", "window": <node WindowJson>, "signatures": ["…", …] }
//   FF_WINDOW=/tmp/w.json FF_WINDOW_OUT=/tmp/w-out.json \
//     npx hardhat run --network localhost scripts/l1-settle-window.js
const { ethers } = require("hardhat");
const fs = require("fs");

const h = (s) => (s.startsWith("0x") ? s : "0x" + s);

async function main() {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== 31337n) throw new Error(`local Hardhat only, not chain ${chainId}`);
  const input = JSON.parse(fs.readFileSync(process.env.FF_WINDOW));
  const w = input.window;
  const v = await ethers.getContractAt("SettlementVerifier", input.settlement);
  const verdicts = ethers.getBytes(h(w.forced_verdicts || ""));
  // The covered hash the contract folds from its own queue and these verdicts must be the one
  // the replicas signed; the public-input hash must be the node's.
  const front = await v.forcedFront();
  let covered = ethers.ZeroHash;
  for (let i = 0; i < verdicts.length; i++) {
    const [d] = await forcedAt(v, front + BigInt(i));
    covered = ethers.keccak256(ethers.solidityPacked(["bytes1", "bytes32", "bytes32", "uint8"], ["0x12", covered, d, verdicts[i]]));
  }
  if (covered !== h(w.forced_covered)) throw new Error(`forced coverage differs from the L1 queue: ${covered}`);
  const pi = await v.computePiHash({
    chainId, verifier: input.settlement, windowId: w.window_id, firstBatchSeq: w.first_batch_seq,
    lastBatchSeq: w.last_batch_seq, sigmaPrev: h(w.sigma_prev), sigmaNext: h(w.sigma_next),
    batchChainCommitment: h(w.batch_chain_commitment), depositChainHead: h(w.deposit_chain_head),
    withdrawalChainHead: h(w.withdrawal_chain_head), exitRoot: h(w.exit_root),
    totalsHash: ethers.keccak256(ethers.solidityPacked(w.domain_totals.map(() => "uint256"), w.domain_totals)),
    forcedCovered: covered, forcedProcessed: w.forced_processed,
  });
  if (pi !== h(w.pi_hash)) throw new Error(`public-input hash differs: contract ${pi}, node ${w.pi_hash}`);
  const s = {
    windowId: w.window_id, sigmaPrev: h(w.sigma_prev), sigmaNext: h(w.sigma_next),
    batchChainCommitment: h(w.batch_chain_commitment), depositChainHead: h(w.deposit_chain_head),
    withdrawalChainHead: h(w.withdrawal_chain_head), exitRoot: h(w.exit_root),
    domainTotals: w.domain_totals.map(BigInt), forcedProcessed: w.forced_processed,
    proof: ethers.keccak256(ethers.solidityPacked(["string", "bytes32"], ["ff-dev-proof/v1", pi])),
    qcSigs: input.signatures.map(h), firstBatchSeq: w.first_batch_seq, lastBatchSeq: w.last_batch_seq,
    forcedVerdicts: verdicts,
  };
  const ws = (w.withdrawals || []).map((x) => ({ account: h(x.account), asset: h(x.asset), domain: x.domain, amount: BigInt(x.amount) }));
  const bridge = await ethers.getContractAt("Bridge", await v.bridge());
  const paidBefore = await Promise.all(ws.map((x) => tokenBalance(x.asset, x.account)));
  const rcpt = await (await v.submitProof(s, ws)).wait();
  const paid = await Promise.all(ws.map(async (x, i) => ((await tokenBalance(x.asset, x.account)) - paidBefore[i]).toString()));
  const reserves = [];
  for (let i = 0; i < Number(await bridge.domainCount()); i++) reserves.push((await bridge.reservesAt(i)).toString());
  const out = {
    gas_used: Number(rcpt.gasUsed),
    sigma: await v.sigma(),
    exit_root: await v.exitRoot(),
    last_window_id: Number(await v.lastWindowId()),
    last_batch_seq: Number(await v.lastBatchSeq()),
    deposits_consumed: Number(await v.depositsConsumed()),
    forced_front: Number(await v.forcedFront()),
    forfeited_bonds: "0x" + (await v.forfeitedBonds()).toString(16),
    withdrawal_head: await v.withdrawalHead(),
    // Token balance change of each payee, in payout order, and the bridge's reserves after.
    paid,
    reserves,
  };
  fs.writeFileSync(process.env.FF_WINDOW_OUT, JSON.stringify(out, null, 2));
  console.log(out);
}

async function tokenBalance(token, account) {
  const t = await ethers.getContractAt("TestToken", token);
  return t.balanceOf(account);
}

// The queue's entry `i` (the contract keeps the array internal; its events carry the digests).
async function forcedAt(v, i) {
  const evs = await v.queryFilter(v.filters.ForcedInclusionQueued(), 0, "latest");
  if (i >= BigInt(evs.length)) throw new Error(`no forced entry ${i}`);
  return [evs[Number(i)].args.digest];
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
