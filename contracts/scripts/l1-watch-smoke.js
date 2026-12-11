// Local Hardhat only (chain id 31337). Deploys a Bridge and a test token, makes deposits and a
// registration, deploys the settlement stack, queues one forced entry, mines past the watcher's
// depth and writes what the nodes need to $FF_L1_SMOKE_OUT. Run against `npx hardhat node`:
//   FF_L1_SMOKE_OUT=/tmp/l1.json npx hardhat run --network localhost scripts/l1-watch-smoke.js
// $FF_SMOKE_PHASE splits it in two, for a settlement whose starting root depends on the token
// address: `bridge` stops before the settlement stack; `settlement` adds it to the bridge in
// $FF_L1_SMOKE_OUT, with Σ0 = $FF_SIGMA0. Unset: both, with a placeholder Σ0.
// ff:synthetic-begin (test amounts, handle and signature words)
const { ethers, network } = require("hardhat");
const fs = require("fs");

async function main() {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== 31337n) throw new Error(`local Hardhat only, not chain ${chainId}`);
  const phase = process.env.FF_SMOKE_PHASE || "all";
  if (!["all", "bridge", "settlement"].includes(phase)) throw new Error(`FF_SMOKE_PHASE: ${phase}`);
  let out = phase === "settlement" ? JSON.parse(fs.readFileSync(process.env.FF_L1_SMOKE_OUT)) : await bridgePhase();
  if (phase !== "bridge") out = await settlementPhase(out);
  for (let i = 0; i < 3; i++) await network.provider.send("evm_mine");
  fs.writeFileSync(process.env.FF_L1_SMOKE_OUT, JSON.stringify(out, null, 2));
  console.log(out);
}

async function bridgePhase() {
  const [gov, alice, bob] = await ethers.getSigners();
  const Bridge = await ethers.getContractFactory("Bridge");
  const bridge = await Bridge.deploy(gov.address);
  const from = (await bridge.deploymentTransaction().wait()).blockNumber;
  const Tok = await ethers.getContractFactory("TestToken");
  const A = await Tok.deploy("Asset A", "AA");
  await bridge.addDomain(3, await A.getAddress());
  for (const u of [alice, bob]) {
    await A.mint(u.address, 1_000_000n);
    await A.connect(u).approve(await bridge.getAddress(), ethers.MaxUint256);
  }
  await (await bridge.connect(alice).deposit(3, 1_500n)).wait();
  await (await bridge.connect(bob).register(9, ethers.id("sig-r"), ethers.id("sig-s"))).wait();
  await (await bridge.connect(bob).deposit(3, 2_500n)).wait();
  return {
    bridge: await bridge.getAddress(),
    token: await A.getAddress(),
    from_block: from,
    deposit_count: Number(await bridge.depositCount()),
    deposit_head: await bridge.depositHead(),
    alice: alice.address,
    bob: bob.address,
  };
}

async function settlementPhase(out) {
  const [gov, alice] = await ethers.getSigners();
  const bridge = await ethers.getContractAt("Bridge", out.bridge);
  // The settlement verifier holds the forced-inclusion queue and settles windows. Replica
  // settlement keys are throwaway local wallets: key i is keccak256("ff-smoke-replica-<i>").
  const replicas = [1, 2, 3, 4].map((i) => new ethers.Wallet(ethers.id(`ff-smoke-replica-${i}`)));
  const Reg = await ethers.getContractFactory("NeighborhoodRegistry");
  const registry = await Reg.deploy(gov.address, 86400, replicas.map((w) => w.address), 1);
  const Dev = await ethers.getContractFactory("LocalDevProofVerifier");
  const dev = await Dev.deploy();
  const bond = ethers.parseEther("0.01");
  const SV = await ethers.getContractFactory("SettlementVerifier");
  const verifier = await SV.deploy(await registry.getAddress(), await bridge.getAddress(), await dev.getAddress(),
    process.env.FF_SIGMA0 || ethers.id("sigma-0"), ethers.ZeroHash, 6 * 3600, 3600, 600, bond, gov.address);
  await bridge.setVerifier(await verifier.getAddress());
  // One entry queued here; the 4-node test queues a second itself, for a request it signs.
  await (await verifier.connect(alice).enqueueForced(ethers.id("ff-smoke-forced-1"), 1, { value: bond })).wait();
  return {
    ...out,
    settlement: await verifier.getAddress(),
    registry: await registry.getAddress(),
    replicas: replicas.map((w) => w.address),
    forced_bond: "0x" + bond.toString(16),
    forced_count: Number(await verifier.forcedLength()),
  };
}
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
// ff:synthetic-end
