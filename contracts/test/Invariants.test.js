// Seeded stateful fuzzing of the settlement contracts on the local chain (audit readiness).
// Random sequences of deposits, windows with withdrawals and internal transfers, forced-inclusion
// entries, bond refunds and adversarial submissions, checked against a reference model after
// every step; each run ends in Exit Mode with every balance claimed or reclaimed.
// More runs: FF_FUZZ_RUNS=20 npx hardhat test test/Invariants.test.js
const { expect } = require("chai");
const { ethers, network } = require("hardhat");
const G = require("./golden/settlement.json");

const { keccak256, solidityPacked, getBytes, ZeroHash } = ethers;
const HOUR = 3600;
const BOND = ethers.parseEther("0.01"); // local-chain test value
const RUNS = Number(process.env.FF_FUZZ_RUNS ?? 4);
const STEPS = Number(process.env.FF_FUZZ_STEPS ?? 30);

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const exitLeaf = (e) =>
  keccak256(solidityPacked(["bytes1", "address", "address", "uint32", "uint256", "uint256"], ["0x00", e.account, e.asset, e.domain, e.available, e.locked]));
const node = (a, b) =>
  BigInt(a) < BigInt(b)
    ? keccak256(solidityPacked(["bytes1", "bytes32", "bytes32"], ["0x01", a, b]))
    : keccak256(solidityPacked(["bytes1", "bytes32", "bytes32"], ["0x01", b, a]));
function buildExit(entries) {
  const key = (e) => [e.account.toLowerCase(), e.asset.toLowerCase(), e.domain.toString(16).padStart(8, "0")].join("|");
  const es = [...entries].sort((a, b) => (key(a) < key(b) ? -1 : 1));
  const levels = [es.map(exitLeaf)];
  while (levels.at(-1).length > 1) {
    const prev = levels.at(-1);
    const next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(i + 1 < prev.length ? node(prev[i], prev[i + 1]) : prev[i]);
    levels.push(next);
  }
  const root = levels.at(-1).length ? levels.at(-1)[0] : ZeroHash;
  const proof = (idx) => {
    const p = [];
    for (let l = 0; l < levels.length - 1; l++) {
      if ((idx ^ 1) < levels[l].length) p.push(levels[l][idx ^ 1]);
      idx >>= 1;
    }
    return p;
  };
  return { entries: es, root, proof };
}
const wNext = (h, w) =>
  keccak256(solidityPacked(["bytes1", "bytes32", "address", "address", "uint32", "uint256"], ["0x11", h, w.account, w.asset, w.domain, w.amount]));
const fNext = (h, d, verdict) => keccak256(solidityPacked(["bytes1", "bytes32", "bytes32", "uint8"], ["0x12", h, d, verdict]));
const dNext = (h, id, account, token, domain, amount) =>
  keccak256(solidityPacked(["bytes1", "bytes32", "uint64", "address", "address", "uint32", "uint256"], ["0x10", h, id, account, token, domain, amount]));
const sigma = (n) => keccak256(ethers.toUtf8Bytes(`fuzz-sigma-${n}`));

async function deploy() {
  const [gov, ...users] = await ethers.getSigners();
  const replicas = G.replica_secrets.map((k) => new ethers.Wallet(k));
  const registry = await (await ethers.getContractFactory("NeighborhoodRegistry")).deploy(gov.address, 86400, replicas.map((w) => w.address), 1);
  const bridge = await (await ethers.getContractFactory("Bridge")).deploy(gov.address);
  const dev = await (await ethers.getContractFactory("LocalDevProofVerifier")).deploy();
  const Tok = await ethers.getContractFactory("TestToken");
  const toks = [await Tok.deploy("Asset A", "AA"), await Tok.deploy("Asset B", "BB")];
  for (const [d, t] of toks.entries()) await bridge.addDomain(d, await t.getAddress());
  const v = await (await ethers.getContractFactory("SettlementVerifier")).deploy(
    await registry.getAddress(), await bridge.getAddress(), await dev.getAddress(), sigma(0), ZeroHash, 6 * HOUR, HOUR, 600, BOND, gov.address);
  await bridge.setVerifier(await v.getAddress());
  const us = users.slice(0, 4);
  for (const u of us) for (const t of toks) {
    await t.mint(u.address, 10_000_000n);
    await t.connect(u).approve(await bridge.getAddress(), ethers.MaxUint256);
  }
  return { v, bridge, toks, us, replicas, assets: await Promise.all(toks.map((t) => t.getAddress())) };
}

describe("Settlement invariants (seeded stateful fuzzing, local chain)", function () {
  this.timeout(600_000);
  let snap;
  beforeEach(async () => { snap = await network.provider.send("evm_snapshot", []); });
  afterEach(async () => { await network.provider.send("evm_revert", [snap]); });

  for (let run = 0; run < RUNS; run++) {
    it(`run ${run}: accounting, solvency, bonds and Exit Mode hold`, async function () {
      const R = rng(0xf00d + run);
      const pick = (xs) => xs[Math.floor(R() * xs.length)];
      const c = await deploy();
      const { v, bridge, toks, us, assets } = c;
      const vAddr = await v.getAddress();
      // Reference model.
      const l2 = us.map(() => [0n, 0n]); // consumed balances in the neighborhood
      const reserves = [0n, 0n];
      const deposits = []; // {id, prev, head, account, domain, amount}
      let consumed = 0; // deposits consumed by accepted windows
      let windowId = 0, batch = 0, sig = sigma(0), wHead = ZeroHash;
      let forcedQ = []; // {digest, by, verdict}
      let forfeited = 0n;
      const pending = new Map(), refundable = new Map();
      let exit = buildExit([]);
      const stats = { windows: 0, deposits: 0, withdrawals: 0, forced: 0, refunds: 0, rejected: 0 };

      const leaves = () => {
        const es = [];
        us.forEach((u, i) => [0, 1].forEach((d) => {
          if (l2[i][d] > 0n) es.push({ account: u.address, asset: assets[d], domain: d, available: l2[i][d], locked: 0n });
        }));
        return es;
      };

      async function submit({ wds, forcedN, signers, mutate }) {
        let wh = wHead;
        for (const w of wds) wh = wNext(wh, w);
        let cov = ZeroHash;
        for (const f of forcedQ.slice(0, forcedN)) cov = fNext(cov, f.digest, f.verdict);
        const depHead = consumedTarget === 0 ? ZeroHash : deposits[consumedTarget - 1].head;
        const s = {
          windowId: windowId + 1, sigmaPrev: sig, sigmaNext: sigma(windowId + 1), batchChainCommitment: sigma(1000 + windowId),
          depositChainHead: depHead, withdrawalChainHead: wh, exitRoot: nextExit.root, domainTotals: totals(),
          forcedProcessed: forcedN, proof: "0x", qcSigs: [], firstBatchSeq: batch + 1, lastBatchSeq: batch + 8,
          forcedVerdicts: ethers.hexlify(Uint8Array.from(forcedQ.slice(0, forcedN).map((f) => f.verdict))),
        };
        if (mutate) mutate(s);
        const pi = await v.computePiHash({
          chainId: 31337, verifier: vAddr, windowId: s.windowId, firstBatchSeq: s.firstBatchSeq, lastBatchSeq: s.lastBatchSeq,
          sigmaPrev: s.sigmaPrev, sigmaNext: s.sigmaNext, batchChainCommitment: s.batchChainCommitment,
          depositChainHead: s.depositChainHead, withdrawalChainHead: s.withdrawalChainHead, exitRoot: s.exitRoot,
          totalsHash: await v.totalsHash(s.domainTotals), forcedCovered: cov, forcedProcessed: s.forcedProcessed,
        });
        s.qcSigs = await Promise.all((signers ?? c.replicas.slice(0, 3)).map((w) => w.signMessage(getBytes(pi))));
        s.proof = keccak256(solidityPacked(["string", "bytes32"], ["ff-dev-proof/v1", pi]));
        return { tx: v.submitProof(s, wds.map((w) => [w.account, w.asset, w.domain, w.amount])), wh };
      }
      let consumedTarget = 0, nextExit = exit;
      const totals = () => [0, 1].map((d) => l2.reduce((a, b) => a + b[d], 0n));

      async function check(where) {
        for (const d of [0, 1]) {
          const r = await bridge.reservesAt(d);
          expect(r, `${where}: reserves model d${d}`).to.equal(reserves[d]);
          expect(await toks[d].balanceOf(await bridge.getAddress()), `${where}: token balance d${d}`).to.equal(r);
          const inFlight = deposits.slice(consumed).filter((x) => x.domain === d).reduce((a, x) => a + x.amount, 0n);
          expect(totals()[d] + inFlight, `${where}: solvency d${d}`).to.equal(r);
        }
        let owed = 0n;
        for (const u of us) owed += BigInt(pending.get(u.address) ?? 0) * BOND + (refundable.get(u.address) ?? 0n);
        expect(await ethers.provider.getBalance(vAddr), `${where}: bonds held`).to.equal(owed + forfeited);
        expect(await v.forfeitedBonds(), `${where}: forfeited`).to.equal(forfeited);
        expect(await v.lastWindowId()).to.equal(BigInt(windowId));
        expect(await v.sigma()).to.equal(sig);
        expect(await v.depositsConsumed()).to.equal(BigInt(consumed));
      }

      for (let step = 0; step < STEPS; step++) {
        const r = R();
        if (r < 0.3) {
          const ui = Math.floor(R() * us.length), d = Math.floor(R() * 2), amt = BigInt(1 + Math.floor(R() * 5000));
          await (await bridge.connect(us[ui]).deposit(d, amt)).wait();
          const prev = deposits.length ? deposits.at(-1).head : ZeroHash;
          const id = deposits.length + 1;
          deposits.push({ id, prev, head: dNext(prev, id, us[ui].address, assets[d], d, amt), ui, account: us[ui].address, domain: d, amount: amt });
          reserves[d] += amt;
          stats.deposits++;
        } else if (r < 0.42) {
          const ui = Math.floor(R() * us.length);
          if ((pending.get(us[ui].address) ?? 0) < 2) {
            const digest = sigma(5000 + step);
            await (await v.connect(us[ui]).enqueueForced(digest, 1 + Math.floor(R() * 2), { value: BOND })).wait();
            // About one in five forced entries turns out invalid (spam): its bond is retained.
            forcedQ.push({ digest, by: us[ui].address, verdict: R() < 0.2 ? 1 : 0 });
            pending.set(us[ui].address, (pending.get(us[ui].address) ?? 0) + 1);
            stats.forced++;
          }
        } else if (r < 0.5) {
          const u = pick(us);
          if ((refundable.get(u.address) ?? 0n) > 0n) {
            await (await v.connect(u).claimRefund()).wait();
            refundable.set(u.address, 0n);
            stats.refunds++;
          } else {
            await expect(v.connect(u).claimRefund()).to.be.revertedWithCustomError(v, "NothingToRefund");
          }
        } else {
          // A window: consume all deposits, apply random transfers (trades) and withdrawals.
          const saved = l2.map((x) => [...x]);
          consumedTarget = deposits.length;
          for (const dp of deposits.slice(consumed)) l2[dp.ui][dp.domain] += dp.amount;
          for (let k = 0; k < 3; k++) {
            const a = Math.floor(R() * us.length), b = Math.floor(R() * us.length), d = Math.floor(R() * 2);
            const x = l2[a][d] / 3n;
            l2[a][d] -= x;
            l2[b][d] += x;
          }
          const wds = [];
          us.forEach((u, i) => [0, 1].forEach((d) => {
            if (l2[i][d] > 0n && R() < 0.25) {
              const amt = 1n + BigInt(Math.floor(R() * Number(l2[i][d])));
              const a = amt > l2[i][d] ? l2[i][d] : amt;
              l2[i][d] -= a;
              wds.push({ account: u.address, asset: assets[d], domain: d, amount: a });
            }
          }));
          nextExit = buildExit(leaves());
          const forcedN = forcedQ.length;

          // Adversarial variants first: each must revert and change nothing.
          const bad = [
            [{ signers: c.replicas.slice(0, 2) }, "QuorumNotMet"],
            [{ mutate: (s) => { s.windowId += 1; } }, "WrongWindow"],
            [{ mutate: (s) => { s.sigmaPrev = sigma(999); } }, "SigmaMismatch"],
            [{ mutate: (s) => { s.domainTotals = [s.domainTotals[0] + reserves[0] + 1n, s.domainTotals[1]]; } }, "ReservesExceeded"],
          ];
          if (wds.length) bad.push([{ mutate: (s) => { s.withdrawalChainHead = sigma(77); } }, "WithdrawalChainMismatch"]);
          const [opts, err] = pick(bad);
          const b = await submit({ wds, forcedN, ...opts });
          await expect(b.tx).to.be.revertedWithCustomError(v, err);
          stats.rejected++;

          const ok = await submit({ wds, forcedN });
          await (await ok.tx).wait();
          windowId++; batch += 8; sig = sigma(windowId); wHead = ok.wh; exit = nextExit; consumed = consumedTarget;
          for (const w of wds) reserves[w.domain] -= w.amount;
          for (const f of forcedQ) {
            pending.set(f.by, pending.get(f.by) - 1);
            if (f.verdict === 0) refundable.set(f.by, (refundable.get(f.by) ?? 0n) + BOND);
            else forfeited += BOND;
          }
          forcedQ = [];
          stats.windows++;
          stats.withdrawals += wds.length;
          void saved;
        }
        await check(`run ${run} step ${step}`);
      }

      // Prover stalls: Exit Mode. Every exit leaf is claimed once; every unconsumed deposit is
      // reclaimed once; afterwards the bridge holds nothing.
      await network.provider.send("evm_increaseTime", [6 * HOUR + 1]);
      await (await v.activateExitMode()).wait();
      const epoch = await v.exitEpoch();
      for (const [i, e] of exit.entries.entries()) {
        const n = await v.exitNullifier(e.account, e.asset, e.domain, epoch);
        await (await v.exitWithdraw(e.account, e.asset, e.domain, e.available, e.locked, n, exit.proof(i))).wait();
        await expect(v.exitWithdraw(e.account, e.asset, e.domain, e.available, e.locked, n, exit.proof(i)))
          .to.be.revertedWithCustomError(v, "NullifierUsed");
        reserves[e.domain] -= e.available;
      }
      for (const dp of deposits.slice(0, consumed).slice(-1)) {
        await expect(v.reclaimDeposit(dp.prev, dp.id, dp.account, dp.domain, dp.amount)).to.be.revertedWithCustomError(v, "DepositConsumed");
      }
      for (const dp of deposits.slice(consumed)) {
        await expect(v.reclaimDeposit(dp.prev, dp.id, dp.account, dp.domain, dp.amount + 1n)).to.be.revertedWithCustomError(v, "DepositNotFound");
        await expect(v.reclaimDeposit(dp.prev, dp.id, us[(dp.ui + 1) % us.length].address, dp.domain, dp.amount))
          .to.be.revertedWithCustomError(v, "DepositNotFound");
        const before = await toks[dp.domain].balanceOf(dp.account);
        await (await v.reclaimDeposit(dp.prev, dp.id, dp.account, dp.domain, dp.amount)).wait();
        expect((await toks[dp.domain].balanceOf(dp.account)) - before).to.equal(dp.amount);
        await expect(v.reclaimDeposit(dp.prev, dp.id, dp.account, dp.domain, dp.amount)).to.be.revertedWithCustomError(v, "DepositAlreadyReclaimed");
        reserves[dp.domain] -= dp.amount;
      }
      for (const d of [0, 1]) {
        expect(await bridge.reservesAt(d)).to.equal(0n);
        expect(reserves[d]).to.equal(0n);
      }
      // Pending forced entries are refundable in Exit Mode; every bond comes back except the
      // ones retained for invalid entries.
      for (const u of us) {
        const owed = BigInt(pending.get(u.address) ?? 0) * BOND + (refundable.get(u.address) ?? 0n);
        if (owed > 0n) await (await v.connect(u).claimRefund()).wait();
      }
      expect(await ethers.provider.getBalance(vAddr)).to.equal(forfeited);
      if (forfeited > 0n) await (await v.sweepForfeited()).wait();
      expect(await ethers.provider.getBalance(vAddr), "nothing left after the sweep").to.equal(0n);
      console.log(`      run ${run}: ${JSON.stringify(stats)}, forfeited bonds ${forfeited / BOND}, unconsumed deposits reclaimed ${deposits.length - consumed}`);
    });
  }

  it("reclaimDeposit is refused outside Exit Mode", async function () {
    const c = await deploy();
    await (await c.bridge.connect(c.us[0]).deposit(0, 10n)).wait();
    await expect(c.v.reclaimDeposit(ZeroHash, 1, c.us[0].address, 0, 10n)).to.be.revertedWithCustomError(c.v, "ExitModeInactive");
  });
});
