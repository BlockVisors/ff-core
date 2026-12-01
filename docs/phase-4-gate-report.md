# Phase 4 gate report — 2026-12-01

**Confidential. Internal only.** Family 4 material. Per dg's decision of 2026-12-01, every contract
runs on a private local development chain (Hardhat, chain id 31337) until the filing receipts
exist; nothing is deployed to a public testnet. Timing numbers come from a shared 4-core
development VM and are regression baselines only (A13).

## The cryptographer gate (A9) shapes this phase

The plan says not to start the folding scheme or the compressor until the independent cryptographer
fixes the folding scheme, curve cycle, compressing proof system, security argument and setup
assumption (Arch §6.9). That has not happened, so the step circuit, folding workers and compressor
are **not built**. Everything that does not depend on that choice is built, and the proof verifier
is a slot (`IProofVerifier`) that the real verifier drops into. On the local chain, that slot holds
`LocalDevProofVerifier`. It is **not a proof system**: it accepts a fixed hash of the public inputs,
and it refuses to deploy or verify on any chain other than 31337.

## Gate status (Arch §11.1, Phase 4)

| Gate | Status | Evidence |
| :--- | :--- | :--- |
| Measured fold/compression time and proof size | **Blocked on A9.** There is no folding scheme or compressor to time. | — |
| Measured L1 verification gas | **Measured, except the proof verifier.** A window costs 160,032 gas with n = 4, 3 signatures, 2 domains and no withdrawals. That includes the 2f+1 signature check, chain checks, reserve check and state updates. 2 withdrawals: 206,373. Covering 1 forced entry: 139,150 (cheaper only because earlier windows already initialized the storage). Proof verification is still the plan's model of ~300,000 per window, so ~460,000 per window before calldata/DA. Other paths: deposit 153,691, Exit Mode activation 53,825, Exit Mode claim 89,381, vault deposit 310,819, vault NAV sync 108,217. All amortized per window, never per trade. | `contracts/test/Settlement.test.js`; `docs/evidence/phase-4-gas.json` |
| Parallel scaling curve | **Blocked on A9 for the prover.** The proof-system-independent part is measured: native segment replay plus the stitch over 40,000 transitions, 80 segments, on 4 cores. 1 worker: 465 ms. 2 workers: 230 ms (2.0×). 4 workers: 153 ms (3.0×). 8 workers: 160 ms (no gain past the core count). The sequential boundary-vector pass took 510 ms and will matter once proving is the bottleneck. | `ff-p4-scaling`; `docs/evidence/phase-4-scaling.json` |
| Live Exit Mode drill | **Done on the local chain** (testnet held by decision). Prover stall: Exit Mode can't be triggered before T_force and can be after it. Once active, proofs and new forced entries are refused. Three users exit with the paths they cached at the last final window, including a resting order's locked funds. Replays, forged nullifiers, tampered balances and wrong assets are refused, and reserves end at zero. A second drill triggers Exit Mode from a forced entry older than T_inc while proofs are still fresh. | `Exit Mode drill` tests |

Totals: 124 Rust tests and 24 contract tests passing, 0 failing. fmt, clippy (no float
arithmetic) and the guardrail lint are clean. The Rust, JavaScript and Solidity encodings are
checked against shared golden vectors: public-input hash, window certificates, exit leaves, proofs
and root, nullifier, and deposit, withdrawal and forced-coverage chains.

## What was built

- **`ff-settle`** (Rust):
  - Window controller: N_max, raised while backlog > B; T_max; A_max. Its parameter check keeps A_max and T_max well below T_force.
  - Deposit and withdrawal hash chains (C7) and the forced-inclusion coverage hash.
  - Exit tree and client-side proofs, mirroring `ExitMerkle.sol`, plus the exit nullifier.
  - Window public inputs, and the replica window certificate (2f+1 EIP-191 secp256k1 signatures) that the verifier checks.
  - Segmenting, boundary vectors and the pairwise merge tree, with a plug-in `SegmentProver` slot.
- **Contracts** (`contracts/src/settlement/`, BUSL-1.1):
  - `NeighborhoodRegistry`:
    - Epochs with n = 3f+1 and quorum 2f+1.
    - Key rotation only through a timelock; activated epochs are never edited.
  - `Bridge`:
    - Per-domain reserves and the on-chain deposit chain.
    - Funds leave only through the verifier.
  - `SettlementVerifier` (window acceptance):
    - Consecutive windows; Σ_prev must equal the stored Σ.
    - Batch continuity, and a deposit prefix that never regresses.
    - The withdrawal chain is recomputed and then paid.
    - Domain totals plus payouts must not exceed reserves.
  - `SettlementVerifier` (forced inclusion and quorum):
    - Withdraw and cancel only, FIFO.
    - A window that leaves an entry older than T_inc is refused.
    - 2f+1 window certificate from the current epoch, then the proof slot.
  - `SettlementVerifier` (Exit Mode):
    - Triggers on T_force or a stale forced entry.
    - Claims are checked against the frozen exit root, with the nullifier recomputed on-chain.
    - The contract is not upgradeable, so nothing can switch Exit Mode off.
  - `Vault` (ERC-4626):
    - Deposits go through the bridge.
    - The share price syncs from the vault's proven exit leaf.
    - In-flight deposits count at face value until a window consumes them.
    - Redemptions pay from idle assets.
- **CI**: the existing `contracts` job runs the new tests. The Rust side fails if the settlement golden file drifts.

## Decisions and open items

| # | Topic | What I did | Needs |
| :-- | :--- | :--- | :--- |
| S1 | **Folding scheme and compressor** | Not built, as the plan requires. Pipeline plumbing and the verifier slot are ready. | Cryptographer engaged and A9 resolved (founder). |
| S2 | **Interface changes vs the p9 draft** | `ProofSubmission` gains `exitRoot` and `forcedProcessed`, and `submitProof` takes the window's withdrawals. **`exitWithdraw` now recomputes the nullifier on-chain:** the draft let the caller pass any unused nullifier, so one balance could be claimed repeatedly. The exit tree is keccak so an EVM chain can check it. Σ keeps the arithmetic-friendly hash. | Cryptographer: the circuit must prove `exitRoot` matches the accounts tree and emit the same nullifier derivation. |
| S3 | **What replicas sign for L1** | One window certificate over the public-input hash, which binds batch_chain_commitment and every other public input, instead of per-batch QCs. | Wiring into `ff-replica` at window close (not done). |
| S4 | **Forced-inclusion spam** | Free queuing would let a griefer flood the queue and trigger Exit Mode. While dg decides, I built the recommended option: `enqueueForced` takes a refundable bond (a constructor parameter) and caps pending entries per account. Covered entries become refundable, and every pending bond is refundable in Exit Mode (`claimRefund`, pull-based). | dg: confirm bond + cap, or pick the cap-only or as-is option. Production bond size and cap are governance parameters. |
| S5 | **Upgradeability** | The contracts are not upgradeable. That is the simplest way to guarantee Exit Mode can't be disabled. | Revisit before audit if timelock + multisig upgrades are wanted (Arch §6.10). |
| S6 | **DA mode 1** | Clients can build and verify exit proofs. Nodes serving Merkle paths on GLOBALLY_FINAL notifications are not built. | A node API, with the Phase 5 SDK. |

## Not done yet

- Step circuit, folding workers, compressor and the real `IProofVerifier` (S1).
- Replica wiring: window close in `ff-replica`, certificate signing, and `FinalityReceipt` upgrade to GLOBALLY_FINAL from `ProofAccepted`.
- Vault withdrawal requests from inside the neighborhood (redemptions beyond idle assets).
