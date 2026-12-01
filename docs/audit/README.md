# Audit-readiness pack (Phase 5)

**Confidential. Internal only.** Nothing in this pack goes to an outside auditor until the filing
receipts exist and the auditor is under NDA (Arch §11.2). Contracts run only on the private local
chain (Hardhat, chain id 31337) per dg's decision of 2026-12-01.

The plan calls for two third-party audits before mainnet: smart contracts and cryptography
(Arch §6.10, §11.1 Phase 5). This pack is what an auditor would receive on day one. Neither audit
has started; engaging the firms is a founder action.

## 1. Smart-contract audit

### Scope

| File | Lines | Role |
| :--- | ---: | :--- |
| `contracts/src/settlement/SettlementVerifier.sol` | 372 | Window acceptance (2f+1 certificate + proof slot), deposit/withdrawal/forced chains, reserve check, Exit Mode, exit claims, deposit reclaim, forced-inclusion bonds |
| `contracts/src/settlement/Bridge.sol` | 91 | Custody per domain, deposit hash chain, payouts only from the verifier |
| `contracts/src/settlement/NeighborhoodRegistry.sol` | 83 | Replica key epochs, timelocked rotation |
| `contracts/src/settlement/Vault.sol` | 93 | ERC-4626 vault; NAV from a proven exit leaf plus in-flight deposits |
| `contracts/src/settlement/ExitMerkle.sol` | 26 | Sorted-pair keccak exit tree |
| `contracts/src/CrucibleRegistry.sol` | 233 | Family 6 credential issuance (t = 3 of m = 5), corpus commit-reveal, revocation, no transfer path |
| `contracts/src/interfaces/*.sol` | 170 | Interfaces |

Out of scope: `LocalDevProofVerifier.sol` (a stand-in that refuses any chain but 31337; it is
replaced by the real verifier once A9 is resolved) and `mocks/`.

Toolchain: Solidity 0.8.28 (npm solc), OpenZeppelin 5, Hardhat 2.30. The plan names Foundry;
Hardhat is used because the Foundry download is blocked in this environment. The tests port
directly.

### Trust assumptions

1. At most f of n = 3f + 1 replicas are faulty. 2f+1 signatures on a window's public-input hash
   are required, and the replica set changes only through the registry's timelock.
2. **The proof verifier is a slot.** Until A9 picks the proof system, the window certificate is the
   only check that the exit root and domain totals match the executed state. A colluding 2f+1
   could post an inflated exit root. The real proof closes this gap; the auditor should treat it
   as open (S1/S2 in the Phase 4 report).
3. Governance holds the bridge's domain list and the registry timelock. Contracts are not
   upgradeable (S5), so Exit Mode cannot be disabled by an upgrade.

### Invariants and where they are tested

| # | Invariant | Tests |
| :--- | :--- | :--- |
| I1 | Bridge token balance per domain equals the recorded reserves | `Invariants.test.js` (every step) |
| I2 | Solvency: consumed L2 balances + unconsumed deposits = reserves; a window whose totals plus payouts exceed reserves is refused | `Invariants.test.js`, `Settlement.test.js` |
| I3 | Windows are sequential, Σ-continuous and batch-contiguous; the deposit prefix never regresses | both |
| I4 | Withdrawals paid equal the proven withdrawal chain | both |
| I5 | Forced entries are covered FIFO; a stale uncovered entry blocks windows and enables Exit Mode | `Settlement.test.js` |
| I6 | Bonds held = bond × pending + unclaimed refunds; every bond is refundable once covered or in Exit Mode | `Invariants.test.js` |
| I7 | Exit Mode: each exit leaf pays once, to its own account, at the frozen exit epoch | both |
| I8 | Exit Mode: each unconsumed deposit is reclaimable once, to its depositor; consumed ones never | `Invariants.test.js` |
| I9 | After every leaf is claimed and every unconsumed deposit reclaimed, reserves are zero | `Invariants.test.js` |
| I10 | Credentials need t distinct current-epoch attestors over the exact payload; revoked or expired fail closed | `CrucibleRegistry.test.js` |

`Invariants.test.js` is seeded stateful fuzzing: random deposits, windows with internal transfers
and withdrawals, forced entries, refunds and one adversarial submission per window (quorum short,
wrong window, Σ mismatch, reserve overdraft, withdrawal-chain tamper), checked against a reference
model after every step, then Exit Mode with every balance claimed. CI runs 4 seeds × 30 steps;
`FF_FUZZ_RUNS=200 FF_FUZZ_STEPS=60 npx hardhat test test/Invariants.test.js` runs longer.

### Findings fixed before audit

| ID | Finding | Fix |
| :--- | :--- | :--- |
| P4-1 | `exitWithdraw` accepted a caller-supplied nullifier, so one balance could be claimed repeatedly (Phase 4 draft) | Nullifier recomputed on-chain |
| P5-1 | **Deposits made after the last accepted window had no Exit Mode path.** They sat in reserves but in no exit leaf, so Exit Mode stranded them. Found by the invariant fuzzer (I9 failed) | `reclaimDeposit(prevHead, id, account, domain, amount)`: Exit Mode only, `id > depositsConsumed`, proven against the bridge's head-to-index map, once per id, paid to the depositor |

### Questions for the auditor

1. Is the bridge's head-to-index map a sound membership proof for `reclaimDeposit` (keccak
   preimage resistance over `0x10 ‖ prev ‖ id ‖ account ‖ token ‖ domain ‖ amount`)?
2. Gas griefing in `submitProof` (withdrawal and forced loops are caller-bounded today).
3. Bond economics: per-account cap vs Sybil accounts (the bond is the real limit).
4. Vault NAV between windows (in-flight deposits at face value).

## 2. Cryptographic audit

**Blocked on A9** for the core subject (folding scheme, curve cycle, compressing proof system,
security argument, setup). What exists today and can be reviewed now:

| Primitive | Where | Use |
| :--- | :--- | :--- |
| ed25519 (dalek, batch verify) | `ff-wire` | Client request signatures |
| secp256k1 ECDSA, RFC 6979, EIP-191, low-s only | `ff-attestor`, `ff-settle` | Attestor credentials, replica window certificates |
| ChaCha20-Poly1305 | `ff-attestor::vault` | Sealed hidden corpus segments |
| sha256 sorted-pair tree (0x03 tag) | `ff-crucible-harness` | Corpus segment commitments |
| keccak256 sorted-pair tree (0x00 leaf / 0x01 node tags) | `ff-settle`, `ExitMerkle.sol` | Exit tree |
| keccak256 domain-separated chains (0x10 / 0x11 / 0x12) | `ff-settle`, `Bridge.sol`, verifier | Deposit, withdrawal, forced chains |
| sha256 hash-chained audit log | `ff-control::audit` | Control-plane audit trail |
| Σ accumulator, placeholder hash | `ff-accum` | Replaced by the arithmetic-friendly hash A9 selects |

Questions for the cryptographer (beyond A9): the exit-root and nullifier statements the circuit
must prove (S2); whether the window certificate's public-input hash binds everything the proof's
public inputs will; domain separation across all keccak uses.

## 3. Cross-language parity

Every encoding exists in more than one language and is checked against shared vectors:
Rust ↔ Solidity (`contracts/test/golden/*.json`), Rust ↔ TypeScript SDK (`sdk/golden/vectors.json`).
A drift in any implementation fails CI.
