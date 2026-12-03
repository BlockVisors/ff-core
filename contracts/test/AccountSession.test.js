// Independent check of the exit-session EIP-712 encoding (A-6): ethers' own typed-data encoder
// and signer must agree with the Rust vector that the server and both SDKs use.
const { expect } = require("chai");
const { ethers } = require("hardhat");
const V = require("../../sdk/golden/vectors.json").account_session;

const domain = { name: "Future Flash", version: "1", chainId: V.chain_id };
const types = {
  AccountSession: [
    { name: "action", type: "string" },
    { name: "origin", type: "string" },
    { name: "account", type: "address" },
    { name: "nonce", type: "bytes32" },
    { name: "expires", type: "uint64" },
  ],
};
const message = {
  action: "Open an exit-path session",
  origin: V.origin,
  account: ethers.getAddress(V.account),
  nonce: V.nonce,
  expires: V.expires_s,
};

describe("Exit-session typed data (A-6)", () => {
  it("matches the Rust domain separator, struct hash and digest", () => {
    const E = ethers.TypedDataEncoder;
    expect(E.hashDomain(domain)).to.equal(V.domain_separator);
    expect(E.from(types).hash(message)).to.equal(V.struct_hash);
    expect(E.hash(domain, types, message)).to.equal(V.digest);
  });

  it("a wallet's signTypedData gives the vector's signature and recovers to the account", async () => {
    // ff:synthetic-begin: synthetic account key from the golden vector.
    const w = new ethers.Wallet(V.secret);
    // ff:synthetic-end
    expect(w.address.toLowerCase()).to.equal(V.account);
    const sig = await w.signTypedData(domain, types, message);
    expect(sig).to.equal(V.signature);
    expect(ethers.verifyTypedData(domain, types, message, sig)).to.equal(w.address);
  });
});
