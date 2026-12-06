// Settlement contracts on the local development chain only (dg, 2026-12-01: no public testnet
// deploy before Family 6 filing receipts). LocalDevProofVerifier is NOT a proof system; it stands
// in for the compressor's verifier (A9) so every other check can be exercised and measured.
const { expect } = require("chai");
const { ethers, network } = require("hardhat");
const fs = require("fs");
const path = require("path");
const G = require("./golden/settlement.json");

const HOUR = 3600;
const BOND = ethers.parseEther("0.01"); // local-chain test value
const GAS = {};
async function gas(label, txp) {
  const tx = await txp;
  const r = await tx.wait();
  GAS[label] = Number(r.gasUsed);
  return r;
}

const { keccak256, solidityPacked, getBytes, ZeroHash } = ethers;

// ---- JS mirrors of ff-settle (checked against the Rust golden vectors below) ----
function exitLeaf(e) {
  return keccak256(solidityPacked(["bytes1", "address", "address", "uint32", "uint256", "uint256"],
    ["0x00", e.account, e.asset, e.domain, e.available, e.locked]));
}
function node(a, b) {
  return BigInt(a) < BigInt(b)
    ? keccak256(solidityPacked(["bytes1", "bytes32", "bytes32"], ["0x01", a, b]))
    : keccak256(solidityPacked(["bytes1", "bytes32", "bytes32"], ["0x01", b, a]));
}
function sortKey(e) {
  return [e.account.toLowerCase(), e.asset.toLowerCase(), e.domain.toString(16).padStart(8, "0"),
    BigInt(e.available).toString(16).padStart(64, "0"), BigInt(e.locked).toString(16).padStart(64, "0")].join("|");
}
function buildExit(entries) {
  const es = [...entries].sort((a, b) => (sortKey(a) < sortKey(b) ? -1 : 1));
  const levels = [es.map(exitLeaf)];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(i + 1 < prev.length ? node(prev[i], prev[i + 1]) : prev[i]);
    levels.push(next);
  }
  const root = levels.length && levels[levels.length - 1].length ? levels[levels.length - 1][0] : ZeroHash;
  const proof = (idx) => {
    const p = [];
    for (let l = 0; l < levels.length - 1; l++) {
      const s = idx ^ 1;
      if (s < levels[l].length) p.push(levels[l][s]);
      idx >>= 1;
    }
    return p;
  };
  const find = (account, asset, domain) =>
    es.findIndex((e) => e.account.toLowerCase() === account.toLowerCase() && e.asset.toLowerCase() === asset.toLowerCase() && e.domain === domain);
  return { entries: es, root, proof, find };
}
function withdrawalNext(head, w) {
  return keccak256(solidityPacked(["bytes1", "bytes32", "address", "address", "uint32", "uint256"],
    ["0x11", head, w.account, w.asset, w.domain, w.amount]));
}
// Forced-coverage chain: each covered entry carries the window's verdict (0 applied, 1 invalid).
function forcedNext(head, d, verdict = 0) {
  return keccak256(solidityPacked(["bytes1", "bytes32", "bytes32", "uint8"], ["0x12", head, d, verdict]));
}
const sigma = (n) => keccak256(ethers.toUtf8Bytes(`sigma-${n}`)); // stand-in Σ values (native Σ uses A9 hash)
const bcc = (n) => keccak256(ethers.toUtf8Bytes(`bcc-${n}`));

async function deployAll(opts = {}) {
  const [gov, alice, bob, carol, dave, feeReserve] = await ethers.getSigners();
  const replicas = G.replica_secrets.map((k) => new ethers.Wallet(k));
  const Reg = await ethers.getContractFactory("NeighborhoodRegistry");
  const registry = await Reg.deploy(gov.address, 86400, replicas.map((w) => w.address), 1);
  const Bridge = await ethers.getContractFactory("Bridge");
  const bridge = await Bridge.deploy(gov.address);
  const Dev = await ethers.getContractFactory("LocalDevProofVerifier");
  const dev = await Dev.deploy();
  const Tok = await ethers.getContractFactory("TestToken");
  const A = await Tok.deploy("Asset A", "AA");
  const B = await Tok.deploy("Asset B", "BB");
  await bridge.addDomain(0, await A.getAddress());
  await bridge.addDomain(1, await B.getAddress());
  const SV = await ethers.getContractFactory("SettlementVerifier");
  const v = await SV.deploy(await registry.getAddress(), await bridge.getAddress(), await dev.getAddress(),
    sigma(0), opts.exitRoot0 ?? ZeroHash, 6 * HOUR, HOUR, 600, BOND, feeReserve.address);
  await bridge.setVerifier(await v.getAddress());
  for (const u of [alice, bob, carol, dave]) {
    await A.mint(u.address, 1_000_000n);
    await B.mint(u.address, 1_000_000n);
    await A.connect(u).approve(await bridge.getAddress(), ethers.MaxUint256);
    await B.connect(u).approve(await bridge.getAddress(), ethers.MaxUint256);
  }
  const st = { window: 0, batch: 0, sigma: sigma(0), wHead: ZeroHash, forcedCovered: [] };
  return { gov, alice, bob, carol, dave, feeReserve, replicas, registry, bridge, dev, A, B, v, st };
}

/// Builds, signs (3 of 4 replicas by default) and submits the next window.
/// `forced` entries are digests (verdict APPLIED) or { d, verdict }.
async function window(ctx, { totals, exit, withdrawals = [], forced = [], signers, proofOverride, mutate, label } = {}) {
  const { v, bridge, st, replicas } = ctx;
  const windowId = st.window + 1;
  const first = st.batch + 1;
  const last = st.batch + 10;
  let wh = st.wHead;
  for (const w of withdrawals) wh = withdrawalNext(wh, w);
  let covered = ZeroHash;
  const fx = forced.map((f) => (typeof f === "string" ? { d: f, verdict: 0 } : f));
  for (const f of fx) covered = forcedNext(covered, f.d, f.verdict);
  const depHead = await bridge.depositHead();
  const s = {
    windowId, sigmaPrev: st.sigma, sigmaNext: sigma(windowId), batchChainCommitment: bcc(windowId),
    depositChainHead: depHead, withdrawalChainHead: wh, exitRoot: exit.root, domainTotals: totals,
    forcedProcessed: forced.length, proof: "0x", qcSigs: [], firstBatchSeq: first, lastBatchSeq: last,
    forcedVerdicts: ethers.hexlify(Uint8Array.from(fx.map((f) => f.verdict))),
  };
  if (mutate) mutate(s);
  const pi = await v.computePiHash({
    chainId: 31337, verifier: await v.getAddress(), windowId: s.windowId, firstBatchSeq: s.firstBatchSeq,
    lastBatchSeq: s.lastBatchSeq, sigmaPrev: s.sigmaPrev, sigmaNext: s.sigmaNext,
    batchChainCommitment: s.batchChainCommitment, depositChainHead: s.depositChainHead,
    withdrawalChainHead: s.withdrawalChainHead, exitRoot: s.exitRoot, totalsHash: await v.totalsHash(s.domainTotals),
    forcedCovered: covered, forcedProcessed: s.forcedProcessed,
  });
  const ws = signers ?? replicas.slice(0, 3);
  s.qcSigs = await Promise.all(ws.map((w) => w.signMessage(getBytes(pi))));
  s.proof = proofOverride ?? keccak256(solidityPacked(["string", "bytes32"], ["ff-dev-proof/v1", pi]));
  const ws_ = withdrawals.map((w) => [w.account, w.asset, w.domain, w.amount]);
  const txp = v.submitProof(s, ws_);
  return { txp, commit: async () => {
    const r = label ? await gas(label, txp) : await (await txp).wait();
    st.window = windowId; st.batch = last; st.sigma = s.sigmaNext; st.wHead = wh;
    return r;
  } };
}

describe("Settlement (local chain)", function () {
  let snap;
  beforeEach(async () => { snap = await network.provider.send("evm_snapshot", []); });
  afterEach(async () => { await network.provider.send("evm_revert", [snap]); });
  after(() => {
    const out = path.join(__dirname, "out");
    fs.mkdirSync(out, { recursive: true });
    fs.writeFileSync(path.join(out, "gas.json"), JSON.stringify(GAS, null, 2) + "\n");
  });

  describe("parity with ff-settle (Rust golden vectors)", function () {
    it("public-input hash, totals hash and window certificate", async function () {
      const c = await deployAll();
      const p = G.pi;
      expect(await c.v.totalsHash(p.domainTotals)).to.equal(p.totalsHash);
      expect(await c.v.computePiHash({ ...p, totalsHash: p.totalsHash })).to.equal(p.hash);
      expect(G.replicas).to.deep.equal(c.replicas.map((w) => w.address.toLowerCase()));
      expect(await c.v.checkQuorum(p.hash, p.sigs.slice(0, 3))).to.equal(3n);
      expect(await c.v.checkQuorum(p.hash, p.sigs)).to.equal(4n);
      await expect(c.v.checkQuorum(p.hash, p.sigs.slice(0, 2))).to.be.revertedWithCustomError(c.v, "QuorumNotMet");
    });

    it("exit leaves, proofs, root and nullifier", async function () {
      const c = await deployAll({ exitRoot0: G.exit.root });
      const js = buildExit(G.exit.entries.map((e) => ({ ...e, available: BigInt(e.available), locked: BigInt(e.locked) })));
      expect(js.root).to.equal(G.exit.root);
      for (const [i, e] of G.exit.entries.entries()) {
        expect(await c.v.exitLeaf(e.account, e.asset, e.domain, e.available, e.locked)).to.equal(e.leaf);
        expect(js.proof(i)).to.deep.equal(e.proof);
        expect(await c.v.verifyExitLeaf(e.account, e.asset, e.domain, e.available, e.locked, e.proof)).to.equal(true);
        expect(await c.v.verifyExitLeaf(e.account, e.asset, e.domain, BigInt(e.available) + 1n, e.locked, e.proof)).to.equal(false);
      }
      const n = G.exit.nullifier;
      expect(await c.v.exitNullifier(n.account, n.asset, n.domain, n.epoch)).to.equal(n.value);
    });

    it("deposit, withdrawal and forced-coverage chains", async function () {
      const d = G.chains.deposit;
      expect(keccak256(solidityPacked(["bytes1", "bytes32", "uint64", "address", "address", "uint32", "uint256"],
        ["0x10", ZeroHash, d.id, d.account, d.token, d.domain, d.amount]))).to.equal(d.head);
      const r = G.chains.registration;
      expect(keccak256(solidityPacked(["bytes1", "bytes32", "uint64", "address", "uint32", "bytes32", "bytes32"],
        ["0x13", r.prev, r.id, r.account, r.handle, r.r, r.s]))).to.equal(r.head);
      const w = G.chains.withdrawal;
      expect(withdrawalNext(ZeroHash, { account: w.account, asset: w.token, domain: w.domain, amount: w.amount })).to.equal(w.head);
      expect(forcedNext(ZeroHash, G.chains.forced.digest, G.chains.forced.verdict)).to.equal(G.chains.forced.head);
    });
  });

  describe("proof windows", function () {
    it("accepts consecutive windows, consumes deposits and pays proven withdrawals", async function () {
      const c = await deployAll();
      const A = await c.A.getAddress(), B = await c.B.getAddress();
      await gas("Bridge.deposit", c.bridge.connect(c.alice).deposit(0, 1000));
      await c.bridge.connect(c.bob).deposit(1, 500);
      let exit = buildExit([
        { account: c.alice.address, asset: A, domain: 0, available: 1000n, locked: 0n },
        { account: c.bob.address, asset: B, domain: 1, available: 400n, locked: 100n },
      ]);
      const w1 = await window(c, { totals: [1000, 500], exit, label: "submitProof(no withdrawals)" });
      await expect(w1.txp).to.emit(c.v, "ProofAccepted").withArgs(1, sigma(1), 1, 10);
      await w1.commit();
      expect(await c.v.sigma()).to.equal(sigma(1));
      expect(await c.v.depositsConsumed()).to.equal(2n);

      const wd = [
        { account: c.alice.address, asset: A, domain: 0, amount: 300n },
        { account: c.bob.address, asset: B, domain: 1, amount: 50n },
      ];
      exit = buildExit([
        { account: c.alice.address, asset: A, domain: 0, available: 700n, locked: 0n },
        { account: c.bob.address, asset: B, domain: 1, available: 350n, locked: 100n },
      ]);
      const before = await c.A.balanceOf(c.alice.address);
      const w2 = await window(c, { totals: [700, 450], exit, withdrawals: wd, label: "submitProof(2 withdrawals)" });
      await w2.commit();
      expect((await c.A.balanceOf(c.alice.address)) - before).to.equal(300n);
      expect(await c.bridge.reservesAt(0)).to.equal(700n);
      expect(await c.v.withdrawalHead()).to.equal(withdrawalNext(withdrawalNext(ZeroHash, wd[0]), wd[1]));
    });

    it("rejects every broken window", async function () {
      const c = await deployAll();
      const A = await c.A.getAddress();
      await c.bridge.connect(c.alice).deposit(0, 1000);
      const exit = buildExit([{ account: c.alice.address, asset: A, domain: 0, available: 1000n, locked: 0n }]);
      const ok = { totals: [1000, 0], exit };
      const bad = async (extra, err) => {
        const w = await window(c, { ...ok, ...extra });
        await expect(w.txp).to.be.revertedWithCustomError(c.v, err);
      };
      await bad({ mutate: (s) => { s.windowId = 2; } }, "WrongWindow");
      await bad({ mutate: (s) => { s.sigmaPrev = sigma(99); } }, "SigmaMismatch");
      await bad({ mutate: (s) => { s.firstBatchSeq = 5; } }, "BatchGap");
      await bad({ mutate: (s) => { s.depositChainHead = sigma(77); } }, "UnknownDepositHead");
      await bad({ mutate: (s) => { s.withdrawalChainHead = sigma(5); } }, "WithdrawalChainMismatch");
      await bad({ totals: [1001, 0] }, "ReservesExceeded");
      await bad({ totals: [1000] }, "TotalsLength");
      await bad({ signers: c.replicas.slice(0, 2) }, "QuorumNotMet");
      await bad({ signers: [c.replicas[0], c.replicas[0], c.replicas[1]] }, "QuorumNotMet");
      await bad({ signers: [c.replicas[0], c.replicas[1], ethers.Wallet.createRandom()] }, "QuorumNotMet");
      await bad({ proofOverride: keccak256("0x1234") }, "ProofRejected");
      await bad({ withdrawals: [{ account: c.alice.address, asset: A, domain: 0, amount: 2000n }], totals: [0, 0] }, "ReservesExceeded");
      // A valid window still goes through afterwards, then a regressed deposit head is refused.
      await (await window(c, ok)).commit();
      await c.bridge.connect(c.alice).deposit(0, 1);
      const h1 = await c.bridge.depositHead();
      const exit2 = buildExit([{ account: c.alice.address, asset: A, domain: 0, available: 1001n, locked: 0n }]);
      await (await window(c, { totals: [1001, 0], exit: exit2 })).commit();
      expect(await c.v.depositHeadConsumed()).to.equal(h1);
      await bad({ totals: [1001, 0], exit: exit2, mutate: (s) => { s.depositChainHead = ZeroHash; } }, "DepositHeadRegressed");
    });

    it("registrations join the deposit chain, are consumed in order and cannot be reclaimed", async function () {
      const c = await deployAll();
      const A = await c.A.getAddress();
      // A signature's two words (the book checks it; the contract only records it).
      const sr = keccak256(ethers.toUtf8Bytes("synthetic registration r"));
      const ss = keccak256(ethers.toUtf8Bytes("synthetic registration s"));
      await c.bridge.connect(c.alice).deposit(0, 1000);
      const h1 = await c.bridge.depositHead();
      await expect(gas("Bridge.register", c.bridge.connect(c.carol).register(7, sr, ss)))
        .to.emit(c.bridge, "Registered");
      const h2 = await c.bridge.depositHead();
      expect(h2).to.equal(keccak256(solidityPacked(["bytes1", "bytes32", "uint64", "address", "uint32", "bytes32", "bytes32"],
        ["0x13", h1, 2, c.carol.address, 7, sr, ss])));
      expect(await c.bridge.depositIndexOf(h2)).to.equal(2n);
      expect(await c.bridge.reservesAt(0)).to.equal(1000n, "a registration moves no funds");
      // A window consumes the registration with the deposit before it.
      const exit = buildExit([{ account: c.alice.address, asset: A, domain: 0, available: 1000n, locked: 0n }]);
      await (await window(c, { totals: [1000, 0], exit })).commit();
      expect(await c.v.depositsConsumed()).to.equal(2n);
      // Unconsumed at Exit Mode: a registration returns nothing, the deposit after it is reclaimed.
      await c.bridge.connect(c.carol).register(8, sr, ss);
      const h3 = await c.bridge.depositHead();
      await c.bridge.connect(c.bob).deposit(0, 40);
      await network.provider.send("evm_increaseTime", [6 * HOUR + 1]);
      await c.v.activateExitMode();
      await expect(c.v.reclaimDeposit(h2, 3, c.carol.address, 0, 0)).to.be.revertedWithCustomError(c.v, "DepositNotFound");
      const b0 = await c.A.balanceOf(c.bob.address);
      await c.v.reclaimDeposit(h3, 4, c.bob.address, 0, 40);
      expect((await c.A.balanceOf(c.bob.address)) - b0).to.equal(40n);
    });

    it("forced inclusion: only withdraw/cancel digests; stale entries block windows that skip them", async function () {
      const c = await deployAll();
      const exit = buildExit([]);
      await expect(c.v.enqueueForced(sigma(1), 3, { value: BOND })).to.be.revertedWithCustomError(c.v, "BadForcedKind");
      const d1 = keccak256(ethers.toUtf8Bytes("withdraw alice 10"));
      await expect(c.v.connect(c.alice).enqueueForced(d1, 1)).to.be.revertedWithCustomError(c.v, "WrongBond");
      await gas("enqueueForced", c.v.connect(c.alice).enqueueForced(d1, 1, { value: BOND }));
      expect((await c.v.oldestForced())[0]).to.equal(d1);
      // Within T_inc a window may leave it queued.
      await (await window(c, { totals: [0, 0], exit })).commit();
      await network.provider.send("evm_increaseTime", [HOUR + 1]);
      const skip = await window(c, { totals: [0, 0], exit });
      await expect(skip.txp).to.be.revertedWithCustomError(c.v, "StaleForcedInclusion");
      const cover = await window(c, { totals: [0, 0], exit, forced: [d1], label: "submitProof(1 forced entry)" });
      await cover.commit();
      expect((await c.v.oldestForced())[0]).to.equal(ZeroHash);
      // Covered: the bond is refundable, once.
      expect(await c.v.refundable(c.alice.address)).to.equal(BOND);
      await expect(c.v.connect(c.alice).claimRefund()).to.changeEtherBalances([c.alice, c.v], [BOND, -BOND]);
      await expect(c.v.connect(c.alice).claimRefund()).to.be.revertedWithCustomError(c.v, "NothingToRefund");
      // Claiming more entries than are queued fails.
      const over = await window(c, { totals: [0, 0], exit, forced: [d1] });
      await expect(over.txp).to.be.revertedWithCustomError(c.v, "ForcedOverrun");
    });
  });

  describe("Exit Mode drill", function () {
    it("prover stall: Exit Mode activates after T_force and users exit with cached proofs", async function () {
      const c = await deployAll();
      const A = await c.A.getAddress(), B = await c.B.getAddress();
      await c.bridge.connect(c.alice).deposit(0, 1000);
      await c.bridge.connect(c.bob).deposit(1, 800);
      await c.bridge.connect(c.carol).deposit(0, 50);
      const exit = buildExit([
        { account: c.alice.address, asset: A, domain: 0, available: 900n, locked: 100n }, // resting order
        { account: c.bob.address, asset: B, domain: 1, available: 800n, locked: 0n },
        { account: c.carol.address, asset: A, domain: 0, available: 50n, locked: 0n },
      ]);
      await (await window(c, { totals: [1050, 800], exit })).commit();
      // Clients cache their paths now (GLOBALLY_FINAL snapshot). Then the prover stalls.
      await expect(c.v.activateExitMode()).to.be.revertedWithCustomError(c.v, "ExitConditionsNotMet");
      await network.provider.send("evm_increaseTime", [6 * HOUR + 1]);
      await gas("activateExitMode", c.v.connect(c.dave).activateExitMode());
      expect(await c.v.exitMode()).to.equal(true);
      expect(await c.v.exitModeActivatedAt()).to.be.greaterThan(0n);
      await expect(c.v.activateExitMode()).to.be.revertedWithCustomError(c.v, "ExitModeActive");
      await expect((await window(c, { totals: [1050, 800], exit })).txp).to.be.revertedWithCustomError(c.v, "ExitModeActive");
      await expect(c.v.enqueueForced(sigma(3), 1, { value: BOND })).to.be.revertedWithCustomError(c.v, "ExitModeActive");

      const epoch = await c.v.exitEpoch();
      const claim = async (who, asset, domain, avail, locked, nOverride, leafAsset) => {
        const i = exit.find(who.address, leafAsset ?? asset, domain);
        const n = nOverride ?? (await c.v.exitNullifier(who.address, asset, domain, epoch));
        return c.v.connect(who).exitWithdraw(who.address, asset, domain, avail, locked, n, exit.proof(i));
      };
      const a0 = await c.A.balanceOf(c.alice.address);
      await gas("exitWithdraw", claim(c.alice, A, 0, 900n, 100n));
      expect((await c.A.balanceOf(c.alice.address)) - a0).to.equal(1000n, "available + locked (resting order cancelled)");
      await expect(claim(c.alice, A, 0, 900n, 100n)).to.be.revertedWithCustomError(c.v, "NullifierUsed");
      await expect(claim(c.bob, B, 1, 800n, 0n, sigma(9))).to.be.revertedWithCustomError(c.v, "BadNullifier");
      await expect(claim(c.bob, B, 1, 801n, 0n)).to.be.revertedWithCustomError(c.v, "BadMembershipProof");
      await expect(claim(c.bob, A, 1, 800n, 0n, undefined, B)).to.be.revertedWithCustomError(c.v, "AssetMismatch");
      // Anyone may submit a claim, but funds always go to the leaf's account.
      const i = exit.find(c.bob.address, B, 1);
      const n = await c.v.exitNullifier(c.bob.address, B, 1, epoch);
      const b0 = await c.B.balanceOf(c.bob.address);
      await c.v.connect(c.dave).exitWithdraw(c.bob.address, B, 1, 800n, 0n, n, exit.proof(i));
      expect((await c.B.balanceOf(c.bob.address)) - b0).to.equal(800n);
      await claim(c.carol, A, 0, 50n, 0n);
      expect(await c.bridge.reservesAt(0)).to.equal(0n);
      expect(await c.bridge.reservesAt(1)).to.equal(0n);
    });

    it("stale forced entry: Exit Mode activates after T_inc even while proofs are fresh", async function () {
      const c = await deployAll();
      await (await window(c, { totals: [0, 0], exit: buildExit([]) })).commit();
      await c.v.connect(c.alice).enqueueForced(sigma(1), 1, { value: BOND });
      await expect(c.v.activateExitMode()).to.be.revertedWithCustomError(c.v, "ExitConditionsNotMet");
      await network.provider.send("evm_increaseTime", [HOUR + 1]);
      await c.v.activateExitMode();
      expect(await c.v.exitMode()).to.equal(true);
      // In Exit Mode, uncovered bonds are refundable too.
      await expect(c.v.connect(c.alice).claimRefund()).to.changeEtherBalance(c.alice, BOND);
    });

    it("at most 2 active forced entries per address; covering one frees a slot", async function () {
      const c = await deployAll();
      expect(await c.v.MAX_ACTIVE_FORCED()).to.equal(2n);
      for (let i = 0; i < 2; i++) await c.v.connect(c.bob).enqueueForced(sigma(10 + i), 2, { value: BOND });
      await expect(c.v.connect(c.bob).enqueueForced(sigma(20), 2, { value: BOND })).to.be.revertedWithCustomError(c.v, "TooManyPending");
      await c.v.connect(c.carol).enqueueForced(sigma(21), 2, { value: BOND });
      expect(await c.v.pendingOf(c.bob.address)).to.equal(2n);
      await (await window(c, { totals: [0, 0], exit: buildExit([]), forced: [sigma(10)] })).commit();
      expect(await c.v.pendingOf(c.bob.address)).to.equal(1n);
      await c.v.connect(c.bob).enqueueForced(sigma(22), 1, { value: BOND });
    });
  });

  describe("forced-queue anti-spam bond", function () {
    it("refunds APPLIED entries, retains INVALID ones; verdicts are bound into the coverage chain", async function () {
      const c = await deployAll();
      const exit = buildExit([]);
      const ok = keccak256(ethers.toUtf8Bytes("cancel bob 1"));
      const spam = keccak256(ethers.toUtf8Bytes("withdraw bob 10^30"));
      await c.v.connect(c.bob).enqueueForced(ok, 2, { value: BOND });
      await c.v.connect(c.bob).enqueueForced(spam, 1, { value: BOND });
      const forced = [{ d: ok, verdict: 0 }, { d: spam, verdict: 1 }];
      // Verdicts must cover exactly the processed prefix and be 0 or 1.
      const short = await window(c, { totals: [0, 0], exit, forced, mutate: (s) => { s.forcedVerdicts = "0x00"; } });
      await expect(short.txp).to.be.revertedWithCustomError(c.v, "ForcedVerdictsLength");
      const bad = await window(c, { totals: [0, 0], exit, forced, mutate: (s) => { s.forcedVerdicts = "0x0002"; } });
      await expect(bad.txp).to.be.revertedWithCustomError(c.v, "BadForcedVerdict");
      // Flipping a verdict after the QC signed changes the PI hash: the quorum no longer matches.
      const flip = await window(c, { totals: [0, 0], exit, forced, mutate: (s) => { s.forcedVerdicts = "0x0000"; } });
      await expect(flip.txp).to.be.revertedWithCustomError(c.v, "QuorumNotMet");
      const w = await window(c, { totals: [0, 0], exit, forced, label: "submitProof(2 forced, 1 invalid)" });
      await expect(w.txp).to.emit(c.v, "ForcedBondForfeited").withArgs(spam, c.bob.address, BOND);
      await w.commit();
      expect(await c.v.pendingOf(c.bob.address)).to.equal(0n);
      expect(await c.v.refundable(c.bob.address)).to.equal(BOND);
      expect(await c.v.forfeitedBonds()).to.equal(BOND);
      await expect(c.v.connect(c.bob).claimRefund()).to.changeEtherBalances([c.bob, c.v], [BOND, -BOND]);
      expect(await ethers.provider.getBalance(await c.v.getAddress())).to.equal(BOND, "the forfeited bond is held until swept");
      // Anyone may sweep; the bond goes only to the fee reserve fixed at deployment.
      expect(await c.v.feeReserve()).to.equal(c.feeReserve.address);
      const sweep = c.v.connect(c.carol).sweepForfeited();
      await expect(sweep).to.emit(c.v, "ForfeitedBondsSwept").withArgs(c.feeReserve.address, BOND);
      await expect(sweep).to.changeEtherBalances([c.feeReserve, c.v], [BOND, -BOND]);
      expect(await c.v.forfeitedBonds()).to.equal(0n);
      await expect(c.v.sweepForfeited()).to.be.revertedWithCustomError(c.v, "NothingToSweep");
    });
  });

  describe("NeighborhoodRegistry", function () {
    it("rotates keys only through the timelock; old keys stop counting", async function () {
      const c = await deployAll();
      const fresh = [1, 2, 3, 4].map(() => ethers.Wallet.createRandom());
      await expect(c.registry.connect(c.alice).proposeEpoch(fresh.map((w) => w.address), 1)).to.be.revertedWithCustomError(c.registry, "NotGovernance");
      await expect(c.registry.proposeEpoch(fresh.slice(0, 3).map((w) => w.address), 1)).to.be.revertedWithCustomError(c.registry, "BadSet");
      await c.registry.proposeEpoch(fresh.map((w) => w.address), 1);
      await expect(c.registry.activatePending()).to.be.revertedWithCustomError(c.registry, "TooEarly");
      await network.provider.send("evm_increaseTime", [86400]);
      await c.registry.activatePending();
      expect(await c.registry.currentEpoch()).to.equal(2n);
      const old = await window(c, { totals: [0, 0], exit: buildExit([]) });
      await expect(old.txp).to.be.revertedWithCustomError(c.v, "QuorumNotMet");
      await (await window(c, { totals: [0, 0], exit: buildExit([]), signers: fresh.slice(1) })).commit();
      expect(await c.registry.isMember(1, c.replicas[0].address)).to.equal(true, "epoch 1 is never edited");
    });
  });

  describe("Vault (ERC-4626)", function () {
    it("deposits go through the bridge; NAV syncs from proven exit leaves; redemptions use idle assets", async function () {
      const c = await deployAll();
      const A = await c.A.getAddress();
      const V = await ethers.getContractFactory("Vault");
      const vault = await V.deploy(A, await c.bridge.getAddress(), await c.v.getAddress(), 0);
      const vAddr = await vault.getAddress();
      await c.A.connect(c.alice).approve(vAddr, ethers.MaxUint256);
      await gas("Vault.deposit", vault.connect(c.alice).deposit(1000n, c.alice.address));
      expect(await vault.balanceOf(c.alice.address)).to.equal(1000n);
      expect(await vault.inFlightTotal()).to.equal(1000n);
      expect(await c.bridge.reservesAt(0)).to.equal(1000n);

      let exit = buildExit([{ account: vAddr, asset: A, domain: 0, available: 1000n, locked: 0n }]);
      await (await window(c, { totals: [1000, 0], exit })).commit();
      await gas("Vault.syncNav", vault.syncNav(1000n, 0n, exit.proof(0)));
      expect(await vault.inFlightTotal()).to.equal(0n);
      expect(await vault.totalAssets()).to.equal(1000n);
      await expect(vault.syncNav(1000n, 0n, exit.proof(0))).to.be.revertedWithCustomError(vault, "StaleSync");

      // Trading gains (+10%) show up only once proven; 200 comes back to the vault as idle assets.
      exit = buildExit([{ account: vAddr, asset: A, domain: 0, available: 900n, locked: 0n }]);
      await c.A.mint(await c.bridge.getAddress(), 100n); // stands in for counterparties' losses settling into reserves
      await expect(vault.syncNav(1100n, 0n, exit.proof(0))).to.be.revertedWithCustomError(vault, "StaleSync");
      // Reserves are tracked by the bridge, so the extra 100 must arrive as a deposit to count.
      await c.bridge.connect(c.bob).deposit(0, 100);
      await (await window(c, { totals: [900, 0], exit, withdrawals: [{ account: vAddr, asset: A, domain: 0, amount: 200n }] })).commit();
      await expect(vault.syncNav(901n, 0n, exit.proof(0))).to.be.revertedWithCustomError(vault, "BadProof");
      await vault.syncNav(900n, 0n, exit.proof(0));
      expect(await vault.totalAssets()).to.equal(1100n);
      // Limited by the 200 idle assets (ERC-4626 rounds down by at most one unit).
      const mw = await vault.maxWithdraw(c.alice.address);
      expect(mw >= 199n && mw <= 200n).to.equal(true);
      const a0 = await c.A.balanceOf(c.alice.address);
      await vault.connect(c.alice).withdraw(mw, c.alice.address, c.alice.address);
      expect((await c.A.balanceOf(c.alice.address)) - a0).to.equal(mw);
      await expect(vault.connect(c.alice).withdraw(2n, c.alice.address, c.alice.address)).to.be.reverted;
    });
  });

  it("the development proof verifier exists only on the local chain", async function () {
    expect((await ethers.provider.getNetwork()).chainId).to.equal(31337n);
    const src = fs.readFileSync(path.join(__dirname, "..", "src", "settlement", "LocalDevProofVerifier.sol"), "utf8");
    expect(src).to.include("block.chainid != 31337");
  });
});
