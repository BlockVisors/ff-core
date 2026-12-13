// Local Hardhat only (chain id 31337). Exit Mode drill from what live nodes settled: lets
// T_force pass, activates Exit Mode, claims every exit leaf a node served for the verifier's
// last window, reclaims deposits no window consumed, and checks that tampered claims, replays
// and consumed deposits are refused. Input, $FF_EXIT:
//   { "settlement": "0x…", "tree": <node ExitTreeJson>,
//     "reclaim": [{ "prev_head", "id", "account", "domain", "amount" }], "consumed": <a consumed id> }
// Writes what happened to $FF_EXIT_OUT.
const { ethers, network } = require("hardhat");
const fs = require("fs");

const h = (s) => (s.startsWith("0x") ? s : "0x" + s);

async function expectRevert(p, name) {
  try {
    await (await p).wait();
  } catch (e) {
    if (String(e.message).includes(name)) return 1;
    throw new Error(`expected ${name}, got ${e.message}`);
  }
  throw new Error(`expected ${name}, but it went through`);
}

async function main() {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== 31337n) throw new Error(`local Hardhat only, not chain ${chainId}`);
  const input = JSON.parse(fs.readFileSync(process.env.FF_EXIT));
  const t = input.tree;
  const v = await ethers.getContractAt("SettlementVerifier", input.settlement);
  const bridge = await ethers.getContractAt("Bridge", await v.bridge());
  if ((await v.lastBatchSeq()) !== BigInt(t.batch_seq)) throw new Error("tree is not at the verifier's last batch");
  if ((await v.exitRoot()) !== h(t.exit_root)) throw new Error("tree root is not the verifier's exit root");
  let refused = 0;

  // Activation: refused while the last proof is fresh, then allowed once T_force has passed.
  refused += await expectRevert(v.activateExitMode(), "ExitConditionsNotMet");
  await network.provider.send("evm_increaseTime", [Number(await v.tForce()) + 1]);
  await network.provider.send("evm_mine");
  await (await v.activateExitMode()).wait();
  const epoch = await v.exitEpoch();

  let claims = 0;
  let claimed = 0n;
  for (const e of t.entries) {
    const amount = BigInt(e.available) + BigInt(e.locked);
    if (amount === 0n) continue;
    const [account, token] = [h(e.account), h(e.token)];
    const proof = e.proof.map(h);
    const n = await v.exitNullifier(account, token, e.domain, epoch);
    refused += await expectRevert(
      v.exitWithdraw(account, token, e.domain, BigInt(e.available) + 1n, e.locked, n, proof), "BadMembershipProof");
    const tok = await ethers.getContractAt("TestToken", token);
    const before = await tok.balanceOf(account);
    await (await v.exitWithdraw(account, token, e.domain, e.available, e.locked, n, proof)).wait();
    if ((await tok.balanceOf(account)) - before !== amount) throw new Error(`claim for ${account} paid the wrong amount`);
    refused += await expectRevert(v.exitWithdraw(account, token, e.domain, e.available, e.locked, n, proof), "NullifierUsed");
    claims++;
    claimed += amount;
  }

  let reclaimed = 0n;
  for (const d of input.reclaim) {
    const args = [h(d.prev_head), d.id, h(d.account), d.domain, BigInt(d.amount)];
    await (await v.reclaimDeposit(...args)).wait();
    refused += await expectRevert(v.reclaimDeposit(...args), "DepositAlreadyReclaimed");
    reclaimed += BigInt(d.amount);
  }
  // A deposit a window consumed is in the exit tree, so it is never reclaimed as well.
  refused += await expectRevert(v.reclaimDeposit(ethers.ZeroHash, input.consumed, ethers.ZeroAddress, 3, 0n), "DepositConsumed");

  const out = {
    exit_epoch: Number(epoch),
    claims,
    claimed: claimed.toString(),
    reclaimed: reclaimed.toString(),
    refused,
    reserves_after: (await bridge.reservesAt(0)).toString(),
  };
  fs.writeFileSync(process.env.FF_EXIT_OUT, JSON.stringify(out, null, 2));
  console.log(out);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
