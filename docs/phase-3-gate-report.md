# Phase 3 gate report — 2026-12-01

**Confidential. Internal only.** Family 6 material. Nothing here is published or deployed to a
public chain before filing receipts exist. Timing numbers come from a shared development VM and are
regression baselines only (A13). Parameter values in tests and in the gate run are synthetic
(`parameter_source: "synthetic"` in the evidence file); production values stay in the sealed store.

## Gate status (Arch §11.1, Phase 3)

| Gate | Status | Evidence |
| :--- | :--- | :--- |
| Metering overhead vs unmetered Wasm | **Measured on dev VM.** A 20,000-iteration integer/memory loop with no host calls ran with a median of 37.8 µs metered and 26.1 µs unmetered, so fuel metering costs 44.7%. Everything else (Cranelift settings, NaN canonicalization) was the same. This is the worst case, because the loop does almost nothing except metered operations. Host-call-heavy strategy modules pay less in relative terms. Fuel is the only deterministic budget, so the overhead is the price of attestable cost. The number to quote comes from the `perf` rig. | `ff-p3-gates` → `metering_overhead`; `docs/evidence/phase-3-gates.json` |
| Mutation-suite detection rate | **100% of non-equivalent mutants detected by outputs** for both reference modules. Each operator was applied at each site, and each integer constant was bumped by one. Classifier: 19 mutants. 11 changed outputs on the corpus, 18 changed the state digest, and 8 never changed outputs even on a 10× wider replay (likely equivalent). Market maker: 53 mutants, 37 changed outputs, 39 changed the digest, 16 likely equivalent. No mutant survived. Separately, every mutant has a different `module_hash`, so none can be admitted under the original credential. | `mutation_suite` |
| False-suspension rate on production-like replay | **0 of 20 replays.** The honest reference market maker ran 500,000 invocations under the envelope derived from its own credential (fuel budget 4,428 from attested p99 2,952; memory cap 2 pages). The replay uses a different generator seed and a heavier shock tail than the corpus (8% vs 5%). Result: 0 envelope violations and 0 suspensions. The margins and V/W used are synthetic. Rerun with the sealed values before relying on the rate. | `false_suspension` |
| 0% attestor disagreement | **Met in-process: 0 of 128.** 5 attestor nodes, each with its own engine, its own copy of the sealed corpus and its own key, evaluated 32 modules (the two reference modules plus 30 mutants), which is 128 pairwise payload comparisons. Every payload matched byte for byte. Cross-machine agreement is covered by the CI parity matrix, which now also runs the strategy-interface workload on Linux x86, Linux ARM, macOS ARM and Windows. Fault drills (cost-model drift on one node, corrupted corpus copy) halt issuance and name the node. | `attestor_agreement`; `ff-attestor` `any_disagreement_halts_issuance_and_files_a_fault` |

Totals: 118 Rust tests and 12 contract tests passing, 0 failing. fmt, clippy (no float
arithmetic) and the guardrail lint are clean. The Phase 0 parity digests are unchanged by the
runtime refactor (same `state_digest` for the 20,000-record reference run).

## What was built

- **Runtime (`ff-wasm-runtime`).**
  - Second host interface, `StrategyV1`: the v1 functions plus `read_book`, `read_position`, `read_param`, `read_judgment` and `emit_order`.
  - It has its own `host_interface_id`, so a credential for one interface never admits under the other.
  - Live instances keep module state across invocations, with per-instance fuel and memory limits.
  - The Crucible run path is the same code, so Phase 0 digests did not move.
- **Harness.** Segmented corpora with hidden and public segments. Strategy-interface scoring (label expectations, schema of 32-byte order intents). Reference market-making module. Synthetic strategy corpus.
- **`ff-attestor`.**
  - Nodes: each node opens the sealed corpus itself, runs the full double-run evaluation, and signs only if its 183 payload bytes equal the candidate.
  - Signatures: EIP-191 over keccak256, secp256k1, RFC 6979. A software HSM stands in for the real HSMs.
  - Halts: any refusal halts issuance with an engine-fault record, even if t nodes agree. Critical failures get no credential.
  - Threshold check: `verify_threshold` mirrors the registry.
  - Corpus vault: hidden segments are encrypted with ChaCha20-Poly1305, opened only with the corpus key, and checked against `C_v`.
  - Corpus manager: commit, deterministic rotation of a fraction of hidden segments into a new version, and reveal with membership proofs only after the last credential under that version expires.
- **`CrucibleRegistry.sol`** (`contracts/`, BUSL-1.1, Hardhat with pinned solc 0.8.28). It implements the frozen `ICrucibleRegistry` without changing it.
  - Issuance:
    - Needs ≥ t distinct current-epoch signers and a committed corpus whose root equals the payload's.
    - Rejects payloads with the critical flag, any execution tier other than Wasm, an expiry outside 30–180 days, malleable (high-s) signatures, and a reissue of the same digest.
  - Governance:
    - Epoch rotation of the attestor set, revocation, and fail-closed `isAdmitted`.
    - Reveal is gated on max(revealNotBefore, last expiry under C_v).
  - There is no transfer path.
  - The tests replay credentials that the Rust network signed (`contracts/test/golden/issuance.json`). The Rust side fails if that file drifts.
- **`ff-strategy`.**
  - Credential cache fed only by sequenced `CredentialUpdate` records, so all replicas hold the same cache. Followers check each update against their own registry view.
  - Fail-closed admission: stale cache, missing, expired, revoked, cost model or host interface mismatch, wrong bytes for the hash, or suspended under this credential.
  - Envelope: fuel budget ⌈F·(1+μ_f)⌉ and memory cap ⌈M·(1+μ_m)⌉ (μ in the sealed store). A breach yields the baseline output (no orders). More than V breaches in W invocations, or any trap, means SUSPENDED. Re-admission needs a new credential.
  - Upgrades: `ConfigRecord::ModuleUpgrade` loads a standby off the hot path and switches at the named batch on every replica.
  - `JudgmentRecord` checks: adapter signature, model allow-list, capture freshness and expiry. The recorded value is replayed, never re-queried.
  - Module intents become ordinary requests through the same sequenced risk checks.
- **`ff-crucible-portal`.**
  - Signed submission with an import-whitelist check.
  - Developer sandbox on public segments only, with a per-record breakdown.
  - Attestation request through the network, returning `CredentialView` JSON in the console's `ff-types.ts` shape. Hidden segments appear as counts only.
  - Every response passes `[TS]` key redaction.
- **`ff-p3-gates`.** The gate measurements above, written to `docs/evidence/phase-3-gates.json`.
- **CI.** New `contracts` job (Hardhat). The parity matrix now also compares strategy-interface digests across 4 platforms. The `[TS]` register adds `envelope_violation_v` and `envelope_window` (names only).

## Decisions and open items

| # | Topic | What I did | Needs |
| :-- | :--- | :--- | :--- |
| R1 | **Registry on a public testnet** | Not deployed. Contract bytecode and calldata on Base Sepolia are public, and the source is Family 6 material. Tests run on a local Hardhat chain. | **Decided by dg (2026-12-01):** hold the public testnet deploy until the Family 6 filing receipts exist. The deploy then needs a deployer key and the governance timelock/multisig addresses. |
| R2 | **Segment tree hashing** | Corpus segments sit under a sorted-pair SHA-256 tree (position-free proofs, which `revealCorpus(version, leaves, proofs)` needs). Unsegmented Phase 0 corpora keep their original flat root. | Cryptographer (A9) may change the hash; the Rust and Solidity sides change together. |
| R3 | **Metering overhead** | Accepted fuel metering as the only budget (wall-clock or epoch interruption is not deterministic). | A `perf`-rig measurement on A13 hardware. |
| R4 | **Strategy ABI** | Context arrives as the invocation input in a fixed encoding. Order intents are 32 bytes, little-endian. `read_param` exposes governance-set public params only. Family 3 output is not readable, because it stays in shadow mode. | Review with whoever writes the first production strategy. |
| R5 | **HSMs and operators** | Software HSM stand-in. Nodes are independent in code and run on threads in the lab. | 5 independently operated machines with HSM-held keys before any real issuance. |

## Not done yet

- Wiring the strategy runtime, `CredentialUpdate`, `JudgmentRecord` and `ConfigRecord` into the `ff-replica` batch body, so they travel in the BFT log. Today the runtime is a deterministic library tested with several replicas fed the same record stream.
- An L1 watcher that reads `CrucibleRegistry` at a finalized height (only the trait and the follower check exist).
- HTTP binding for the portal. Calibration runner (advisory k·F display).
- `ParamUpdate` (Family 3): not consumed while Family 3 is in shadow mode.
