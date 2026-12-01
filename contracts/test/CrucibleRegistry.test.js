// CrucibleRegistry against credentials produced and signed by the Rust attestor network
// (golden/issuance.json, written by crates/ff-attestor/tests/network.rs). Synthetic lab data.
const { expect } = require("chai");
const { ethers, network } = require("hardhat");
const G = require("./golden/issuance.json");

const DAY = 86400n;

async function deploy(t = G.t, members = G.attestors) {
  const [gov, other] = await ethers.getSigners();
  const F = await ethers.getContractFactory("CrucibleRegistry");
  const r = await F.deploy(gov.address, members, t);
  return { r, gov, other };
}

async function withCorpus(opts) {
  const d = await deploy(opts?.t, opts?.members);
  await d.r.commitCorpus(G.corpus.version, G.corpus.root, BigInt(G.corpus.reveal_not_before));
  return d;
}

async function setTime(ts) {
  await network.provider.send("evm_setNextBlockTimestamp", [Number(ts)]);
  await network.provider.send("evm_mine");
}

function flip(hex, byteIndex) {
  const b = ethers.getBytes(hex);
  b[byteIndex] ^= 1;
  return ethers.hexlify(b);
}

describe("CrucibleRegistry", function () {
  // Every test starts from the same chain state and clock.
  let snap;
  beforeEach(async () => {
    snap = await network.provider.send("evm_snapshot", []);
  });
  afterEach(async () => {
    await network.provider.send("evm_revert", [snap]);
  });

  it("payload digest matches the Rust attestor (byte parity)", async function () {
    expect(ethers.keccak256(G.payload)).to.equal(G.payload_digest);
    expect(ethers.getBytes(G.payload).length).to.equal(183);
  });

  it("Rust-signed signatures recover to the registered attestors (EIP-191)", async function () {
    const msgHash = ethers.hashMessage(ethers.getBytes(G.payload_digest));
    G.sigs.forEach((s, i) => {
      expect(ethers.recoverAddress(msgHash, s).toLowerCase()).to.equal(G.attestors[i]);
    });
  });

  it("issues with 3 of 5 and decodes every field like the Rust encoder", async function () {
    const { r } = await withCorpus();
    await expect(r.issue(G.payload, G.sigs.slice(0, 3)))
      .to.emit(r, "CredentialIssued")
      .withArgs(G.fields.module_hash, G.payload_digest, BigInt(G.fields.expiry));
    const c = await r.credentialOf(G.fields.module_hash);
    expect(c.moduleHash).to.equal(G.fields.module_hash);
    expect(c.costModelId).to.equal(G.fields.cost_model_id);
    expect(c.hostInterfaceId).to.equal(G.fields.host_interface_id);
    expect(c.corpusRoot).to.equal(G.fields.corpus_root);
    expect(c.corpusVersion).to.equal(BigInt(G.fields.corpus_version));
    expect(c.integrityQ).to.equal(BigInt(G.fields.integrity_q));
    expect(c.efficiencyQ).to.equal(BigInt(G.fields.efficiency_q));
    expect(c.eceQ).to.equal(BigInt(G.fields.ece_q));
    expect(c.envelope.fuelP99).to.equal(BigInt(G.fields.fuel_p99));
    expect(c.envelope.peakPages).to.equal(BigInt(G.fields.peak_pages));
    expect(c.expiry).to.equal(BigInt(G.fields.expiry));
    expect(c.payloadDigest).to.equal(G.payload_digest);
    const [ok, env, exp] = await r.isAdmitted(G.fields.module_hash, G.fields.cost_model_id, G.fields.host_interface_id);
    expect(ok).to.equal(true);
    expect(env.fuelP99).to.equal(BigInt(G.fields.fuel_p99));
    expect(exp).to.equal(BigInt(G.fields.expiry));
  });

  it("rejects fewer than t, duplicates, strangers, malformed and malleable signatures", async function () {
    const { r } = await withCorpus();
    await expect(r.issue(G.payload, G.sigs.slice(0, 2))).to.be.revertedWithCustomError(r, "BelowThreshold");
    await expect(r.issue(G.payload, [G.sigs[0], G.sigs[0], G.sigs[1]])).to.be.revertedWithCustomError(r, "DuplicateAttestor");
    const stranger = ethers.Wallet.createRandom();
    const foreign = stranger.signingKey.sign(ethers.hashMessage(ethers.getBytes(G.payload_digest))).serialized;
    await expect(r.issue(G.payload, [G.sigs[0], G.sigs[1], foreign])).to.be.revertedWithCustomError(r, "UnknownAttestor");
    await expect(r.issue(G.payload, [G.sigs[0], G.sigs[1], "0x1234"])).to.be.revertedWithCustomError(r, "BadSignature");
    // High-s twin of a valid signature: s' = n - s, v flipped.
    const sig = ethers.Signature.from(G.sigs[2]);
    const n = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    const highS = ethers.concat([sig.r, ethers.toBeHex(n - BigInt(sig.s), 32), ethers.toBeHex(sig.v === 27 ? 28 : 27, 1)]);
    await expect(r.issue(G.payload, [G.sigs[0], G.sigs[1], highS])).to.be.revertedWithCustomError(r, "BadSignature");
  });

  it("a single flipped payload byte invalidates every signature", async function () {
    const { r } = await withCorpus();
    // Byte 140 is inside ece_q: still a well-formed payload, but no attestor signed it.
    await expect(r.issue(flip(G.payload, 140), G.sigs.slice(0, 3))).to.be.revertedWithCustomError(r, "UnknownAttestor");
  });

  it("requires a committed corpus whose root matches the payload", async function () {
    const { r } = await deploy();
    await expect(r.issue(G.payload, G.sigs)).to.be.revertedWithCustomError(r, "CorpusNotCommitted");
    const d2 = await deploy();
    await d2.r.commitCorpus(G.corpus.version, ethers.ZeroHash.replace(/0$/, "1"), 0);
    await expect(d2.r.issue(G.payload, G.sigs)).to.be.revertedWithCustomError(d2.r, "CorpusRootMismatch");
    await expect(d2.r.commitCorpus(G.corpus.version, G.corpus.root, 0)).to.be.revertedWithCustomError(d2.r, "CorpusAlreadyCommitted");
  });

  it("rejects payloads with the critical flag, wrong length, or a reissue of the same digest", async function () {
    const { r } = await withCorpus();
    await expect(r.issue(flip(G.payload, 152), G.sigs)).to.be.revertedWithCustomError(r, "CriticalFailure");
    await expect(r.issue(G.payload + "00", G.sigs)).to.be.revertedWithCustomError(r, "BadPayloadLength");
    await r.issue(G.payload, G.sigs);
    await expect(r.issue(G.payload, G.sigs)).to.be.revertedWithCustomError(r, "AlreadyIssued");
  });

  it("a new attestor epoch stops old signatures counting", async function () {
    const { r } = await withCorpus();
    const fresh = Array.from({ length: 5 }, () => ethers.Wallet.createRandom().address);
    await r.setAttestorSet(fresh, 3);
    const [epoch, t, m] = await r.attestorSet();
    expect(epoch).to.equal(2n);
    expect(t).to.equal(3n);
    expect(m).to.equal(5n);
    await expect(r.issue(G.payload, G.sigs.slice(0, 3))).to.be.revertedWithCustomError(r, "UnknownAttestor");
  });

  it("only governance commits, revokes and changes the set", async function () {
    const { r, other } = await withCorpus();
    await expect(r.connect(other).commitCorpus(99, G.corpus.root, 0)).to.be.revertedWithCustomError(r, "NotGovernance");
    await expect(r.connect(other).setAttestorSet(G.attestors, 3)).to.be.revertedWithCustomError(r, "NotGovernance");
    await r.issue(G.payload, G.sigs.slice(0, 3));
    await expect(r.connect(other).revoke(G.fields.module_hash, ethers.ZeroHash)).to.be.revertedWithCustomError(r, "NotGovernance");
  });

  it("revocation and expiry make isAdmitted fail closed; id mismatches never admit", async function () {
    const { r } = await withCorpus();
    await r.issue(G.payload, G.sigs.slice(0, 3));
    const ids = [G.fields.module_hash, G.fields.cost_model_id, G.fields.host_interface_id];
    expect((await r.isAdmitted(...ids))[0]).to.equal(true);
    expect((await r.isAdmitted(ids[0], flip(ids[1], 0), ids[2]))[0]).to.equal(false);
    expect((await r.isAdmitted(ids[0], ids[1], flip(ids[2], 0)))[0]).to.equal(false);

    const d2 = await withCorpus();
    await d2.r.issue(G.payload, G.sigs.slice(0, 3));
    await d2.r.revoke(G.fields.module_hash, ethers.id("suspended"));
    expect((await d2.r.isAdmitted(...ids))[0]).to.equal(false);

    await setTime(BigInt(G.fields.expiry));
    expect((await r.isAdmitted(...ids))[0]).to.equal(false);
  });

  it("reveals retired segments only after the last credential under C_v expired", async function () {
    const { r } = await withCorpus();
    await r.issue(G.payload, G.sigs.slice(0, 3));
    const R = G.reveal;
    await setTime(BigInt(G.corpus.reveal_not_before));
    // Past revealNotBefore but the credential (expiry) is still live.
    await expect(r.revealCorpus(R.version, R.leaves, R.proofs)).to.be.revertedWithCustomError(r, "RevealTooEarly");
    await setTime(BigInt(G.fields.expiry));
    await expect(r.revealCorpus(R.version, R.leaves, R.proofs))
      .to.emit(r, "CorpusRevealed")
      .withArgs(R.version, G.corpus.root);
    await expect(r.revealCorpus(R.version, [flip(R.leaves[0], 0)], [R.proofs[0]])).to.be.revertedWithCustomError(r, "RevealProofInvalid");
  });

  it("has no transfer path", async function () {
    const F = await ethers.getContractFactory("CrucibleRegistry");
    const names = F.interface.fragments.filter((f) => f.type === "function").map((f) => f.name.toLowerCase());
    expect(names.some((n) => n.includes("transfer") && n !== "transfergovernance")).to.equal(false);
    expect(names).to.not.include("approve");
  });
});
