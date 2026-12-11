// Local Hardhat only (chain id 31337). Deploys a Bridge and a test token, makes deposits and a
// registration, mines past the watcher's depth and writes what the watcher must find to
// $FF_L1_SMOKE_OUT. Run against `npx hardhat node`:
//   FF_L1_SMOKE_OUT=/tmp/l1.json npx hardhat run --network localhost scripts/l1-watch-smoke.js
// ff:synthetic-begin (test amounts, handle and signature words)
const { ethers, network } = require("hardhat");
const fs = require("fs");

async function main() {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== 31337n) throw new Error(`local Hardhat only, not chain ${chainId}`);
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
  // The settlement verifier holds the forced-inclusion queue. Replica keys here are throwaway
  // local wallets: this deployment only queues forced entries, it never settles a window.
  const replicas = [1, 2, 3, 4].map((i) => new ethers.Wallet(ethers.id(`ff-smoke-replica-${i}`)));
  const Reg = await ethers.getContractFactory("NeighborhoodRegistry");
  const registry = await Reg.deploy(gov.address, 86400, replicas.map((w) => w.address), 1);
  const Dev = await ethers.getContractFactory("LocalDevProofVerifier");
  const dev = await Dev.deploy();
  const bond = ethers.parseEther("0.01");
  const SV = await ethers.getContractFactory("SettlementVerifier");
  const verifier = await SV.deploy(await registry.getAddress(), await bridge.getAddress(), await dev.getAddress(),
    ethers.id("sigma-0"), ethers.ZeroHash, 6 * 3600, 3600, 600, bond, gov.address);
  await bridge.setVerifier(await verifier.getAddress());
  // One entry queued here; the 4-node test queues a second itself, for a request it signs.
  await (await verifier.connect(alice).enqueueForced(ethers.id("ff-smoke-forced-1"), 1, { value: bond })).wait();
  for (let i = 0; i < 3; i++) await network.provider.send("evm_mine");
  const out = {
    bridge: await bridge.getAddress(),
    settlement: await verifier.getAddress(),
    forced_bond: "0x" + bond.toString(16),
    forced_count: Number(await verifier.forcedLength()),
    token: await A.getAddress(),
    from_block: from,
    deposit_count: Number(await bridge.depositCount()),
    deposit_head: await bridge.depositHead(),
    alice: alice.address,
    bob: bob.address,
  };
  fs.writeFileSync(process.env.FF_L1_SMOKE_OUT, JSON.stringify(out, null, 2));
  console.log(out);
}
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
// ff:synthetic-end
