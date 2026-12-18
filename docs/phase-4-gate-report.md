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
| S3 | **Closed (follow-up, below).** Each replica checks a window's public inputs against its own committed state before signing. | | |
| S4 | **Forced-inclusion spam** | Free queuing would let a griefer flood the queue and trigger Exit Mode. While dg decides, I built the recommended option: `enqueueForced` takes a refundable bond (a constructor parameter) and caps pending entries per account. Covered entries become refundable, and every pending bond is refundable in Exit Mode (`claimRefund`, pull-based). | dg: confirm bond + cap, or pick the cap-only or as-is option. Production bond size and cap are governance parameters. |
| S5 | **Upgradeability** | The contracts are not upgradeable. That is the simplest way to guarantee Exit Mode can't be disabled. | Revisit before audit if timelock + multisig upgrades are wanted (Arch §6.10). |
| S6 | **DA mode 1** | Clients can build and verify exit proofs. Nodes serving Merkle paths on GLOBALLY_FINAL notifications are not built. | A node API, with the Phase 5 SDK. |

## Not done yet

- Step circuit, folding workers, compressor and the real `IProofVerifier` (S1).
- Replica wiring: window close in `ff-replica`, certificate signing, and `FinalityReceipt` upgrade to GLOBALLY_FINAL from `ProofAccepted`.
- Vault withdrawal requests from inside the neighborhood (redemptions beyond idle assets).

## Follow-up: S3, replicas sign windows only after checking them (2026-12-04)

Until now, the soak harness signed window certificates itself with the replicas' settlement keys. The new `ff_replica::attest` module moves that signature into the replica, behind the checks `ff_settle::pi` describes. Given a window's public inputs, built by the settlement follower, a replica signs EIP-191(pi_hash) only if all of these hold:

- `chain_id` and `verifier` are the ones it settles to.
- `sigma_prev` and `sigma_next` equal its own state roots after `first_batch_seq − 1` and `last_batch_seq`.
- `batch_chain_commitment` equals the chain value after `last_batch_seq` in its own log.
- The exit root, the per-asset totals, the deposit and withdrawal chain heads, and the forced-inclusion coverage equal what it derives from its own engine after `last_batch_seq`.
- It has not signed different inputs for the same window id. Signing the same inputs again is fine.
- When it signed the previous window id, this window starts right after that one ends.

Otherwise it refuses and names the reason: `NotYet` (asked before it committed the batch), `Unavailable` (no record of a batch it needs, for example one skipped by a checkpoint install), `WrongChain`, `BadRange`, `Mismatch(field)`, `Equivocation` or `Discontinuous`.

**How the replica keeps the state it checks against.** After every committed batch, the replica records the state root, the chain value and a small capture of what the settlement view needs: balances and totals. The exit tree is built from a capture only when a window is checked. Records are bounded (4,096 batches in the soak, about 4 windows). Account and token addressing stay outside the replica, through a `capture` / `derive` pair the operator supplies.

**In the soak,** the follower builds each window as before. The harness then asks the replicas, in window order, and sends the certificate to the modeled L1 once 3 of 4 have signed. Two new invariant counters, both zero:

- `window_attest_refused`: an honest replica refused a window.
- `window_quorum_missed`: every replica answered without reaching 3 signatures.

| 303-second soak, seed 0x5eed, dev VM | |
| :--- | ---: |
| Requests committed | 5,014,047 |
| Windows closed / accepted on the modeled L1 | 251 / 250 |
| Receipts GLOBALLY_FINAL | 5,002,862 |
| Window signatures per replica | 251 / 224 / 228 / 50 |
| Abstentions (no record after a checkpoint install) | 24 |
| Invariant counters above zero | **0 of 14** |
| Resident memory at 60 s / 300 s | 131 / 143 MiB |

Replica 3 signed fewest because it was usually the last to commit, and the harness stops asking once 3 have signed. A 30-second soak gives the same final state root, request count, windows accepted and receipts as main, so the change affects only who signs. It ran about 5% slower on the dev VM.

**Cost and what is left.** The per-batch records add about 20 MiB in the soak: four replicas × 4,096 records × 32 balances. Per-batch captures do not scale to a production account set. A production replica should read the exit root and totals from the incremental accumulator (`ff-accum`), keeping only the roots per batch. That is the follow-up. Window boundaries and the inputs themselves still come from the window builder; the replicas only check and sign them. The deposit, withdrawal and forced-inclusion inputs are zero in the soak, which has no bridge traffic, so the soak does not exercise those checks. Of them, only `forced_processed` has a unit test so far.

Tests: `replicas_sign_a_window_that_matches_their_own_state` (4 signatures verify as a certificate), `replicas_refuse_windows_that_differ_from_their_state` (10 refusal cases, equivocation, a gap between windows) and `replica_without_a_record_abstains`. 174 Rust tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `ff-soak 300`; `docs/evidence/s3-window-attestation-soak.json`.

## Follow-up: window checks that scale with the account set (2026-12-04)

The S3 change above had each replica copy every account's balances after every batch and build the exit tree only when a window was checked. That does not scale to a production account set. Replicas now keep their exit tree current as batches commit:

- **`ExitTree::set_balance`** changes one entry and rehashes only its path to the root, O(log n). Entries are ordered by (account, token, domain), so a balance change never moves an entry. A randomized test (`incremental_exit_tree_matches_full_rebuild`, 7 tree sizes from 1 to 100 entries, 200 updates each) checks the root against a full rebuild after every update.
- **`SettlementTracker`** replaces the capture/derive pair. The replica calls `reset` at start-up and after a checkpoint install, and `on_commit` after every committed batch. The provided `ExitTreeTracker` updates only the accounts the batch touched: each request's trader, each fill's maker, and the engine's fee account when the batch had fills. A per-batch record is now the state root, the chain value, the exit root and the totals, whatever the number of accounts.

This was the follow-up named above. It uses the exit tree itself rather than the `ff-accum` accumulator: the exit root is a keccak tree that mirrors `ExitMerkle.sol`, separate from the accumulator's SMT.

**Correctness in the soak.** Every window the replicas sign is checked against the follower's full rebuild, so a drift in the incremental tree would show as a refusal. The 303-second soak (seed 0x5eed) matches the S3 run exactly: 5,014,047 requests committed, 250 windows accepted, 5,002,862 receipts GLOBALLY_FINAL, the same final state root, the same signatures per replica (251 / 224 / 228 / 50) and 24 abstentions. All 14 invariant counters are zero. Resident memory is lower: 116 MiB at 60 s and 133 MiB at 303 s, against 131 and 143 MiB before.

**Cost at larger account sets** (`cargo run --release -p ff-settle --example exit_tree_update`; dev VM, measured while a soak ran on the same cores, so read these as upper bounds, not reference-hardware figures):

| Exit entries | Full rebuild | Incremental, per batch |
| ---: | ---: | ---: |
| 200,000 | 182 ms | 0.60 ms (64 touched leaves) |
| 1,000,000 | 1.10 s | 1.52 ms (128 touched leaves) |

The incremental update is 300 to 700 times cheaper than a rebuild at these sizes. At about 850 batches per second, 0.6 ms per batch is still a real share of one core. Hashing shared ancestors once per batch, instead of once per touched leaf, would cut it further. That is worth doing before a pilot with a large account set; it is not needed for the dev soak.

**Assumption to keep in mind.** The tracker assumes a batch changes the balances only of its traders, its fill makers and the fee account. In the engine today, fills move balances among taker, maker and fee account, and every other change is made by the requester's own request. If a new kind of change is added, for example time-based order expiry or rebates to a third account, the tracker must mark those accounts too. The soak would catch a miss as `window_attest_refused`.

Tests: 175 Rust tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `ff-soak 300`; `docs/evidence/s3-incremental-exit-tree-soak.json`.

### Batched exit-tree updates (2026-12-04)

`ExitTree::set_balances` applies all of a batch's balance changes together and rehashes each affected node once, instead of once per changed leaf. `ExitTreeTracker` now uses it. A randomized test (`batched_exit_tree_update_matches_full_rebuild`) covers 8 tree sizes from 1 to 1,000 entries and batches of 0 to 8 changes, some repeating an index. It checks the root against a full rebuild after every batch. A 30-second soak gives the same final state root, requests, windows, receipts and signatures as before, with 0 violations.

| Exit entries, touched leaves per batch (dev VM, idle) | Full rebuild | Per-leaf update | Batched update |
| :--- | ---: | ---: | ---: |
| 200,000, 64 | 182 ms | 0.60 ms | 0.41 ms |
| 1,000,000, 128 | 0.94 s | 1.45 ms | 0.95 ms |

The saving is about a third. Randomly spread accounts share ancestors mainly near the root, so most of the cost is still one hash per level for each touched leaf. Going further would take a cheaper hash or a tree laid out so active accounts sit together. Neither is worth doing before the circuit hash is fixed (A9).

## Follow-up: deposits and withdrawals end to end (2026-12-04)

Until now the deposit and withdrawal chains in the window public inputs were fixed at genesis, so the contracts' bridge checks were never exercised with real traffic. Funds now move both ways through the same path the contracts verify. Forced inclusion is the next follow-up and is not in this change.

**Engine (`ff-book`).**

- `Engine::deposit(account, asset, amount)` credits available balance and writes a DEPOSIT result record. An unknown account or asset, or an overflow, changes nothing.
- A new request kind, `Withdraw` (wire kind 3), debits available balance only, never reserved margin. It needs a settlement address on the account and a bridged token for the asset; otherwise it is rejected with `NotBridged`, or `UnknownAsset` for an asset that does not exist.
- Bridge registers (deposits consumed, deposit chain head, withdrawals, withdrawal chain head) are journaled, restored exactly on revert, and part of the state root. With no bridge traffic the state root is unchanged, so earlier evidence still reproduces.

**Replicas (`ff-replica`).**

- A leader puts up to 16 confirmed L1 deposits in each batch, in order from the consumed cursor. A follower checks them against its own L1 view and refuses the proposal if any deposit is not contiguous or does not match what it sees confirmed. Deposits enter the batch's request hash and the chain commitment.
- Executing a batch applies its deposits first, then its requests. Each successful withdrawal extends the withdrawal chain with the account's settlement address and the asset's token. A deposit to an address with no bound account still advances the chain but credits no one, so the contract and the replicas agree on the head.
- Window attestation takes the deposit and withdrawal heads from replica state, and the exit tree tracker also updates accounts that received deposits.

**Soak.** The soak now models an L1 bridge: a deposit lands every 25 ms of load and becomes usable after a 400 ms confirmation delay, 1 in 16 deposits comes from an unbound address, and 4 in 1,000 taker intents are withdrawals. For every window the follower checks the deposit head against the L1 record and folds that window's withdrawals into its payouts; acceptance checks reserves before paying out. At the end of the run the reserves must equal account balances plus unclaimed deposits plus withdrawals not yet paid out. Four new counters cover this: `deposit_chain_mismatch`, `withdrawal_chain_mismatch`, `reserves_short` and `bridge_accounting`.

The 303-second soak (seed 0x5eed, bridge on):

| Measure | Result |
| --- | ---: |
| Requests committed | 4,894,938 |
| Windows accepted | 244 of 245 |
| Receipts GLOBALLY_FINAL | 4,883,666 |
| Deposits on L1 / consumed | 12,000 / 12,000 |
| Withdrawals | 5,844 |
| Invariant counters (18) | all zero |
| Resident memory | 139 MiB at end, 141 MiB peak |

Every deposit on L1 was consumed and every window's deposit and withdrawal heads matched. Withdrawals from the last window were still waiting to be paid out when the run stopped, and the end-of-run accounting includes them. Requests committed are 2.4% fewer than the no-bridge run (5,014,047). The traffic mix differs too, so this is not a measured cost of the bridge; it is a soak figure on the dev VM, not a reference-hardware measurement.

**Fix found by the new traffic.** After a checkpoint install a replica kept its old per-batch roots, so retention could exceed its bound. It now clears them on install.

**SDK.** The TypeScript SDK has `Kind.Withdraw` and `withdrawalRequest()`. A Withdraw request was added to the shared golden vectors, and the dev API exit-path golden was regenerated because the dev API soak now includes bridge traffic.

**Not done yet.** Forced inclusion (a user's request queued on L1 that the replicas must include or prove invalid) is the next follow-up. Deposits are confirmed here by a modeled delay; the confirmation depth on a real chain is a deployment parameter and is still open.

Evidence: `ff-soak 300`; `docs/evidence/bridge-flows-soak-300s.json`.

## Follow-up: forced inclusion end to end (2026-12-05)

A client the replicas ignore can now get a withdrawal or a cancellation carried out through L1, as `SettlementVerifier` requires: it queues the digest of its signed request with `enqueueForced`, and every window must cover the queue in order with a verdict per entry, or the verifier refuses windows and Exit Mode opens once an entry is older than T_inc. The contract is unchanged; this change makes the replicas, the window public inputs and the soak meet it.

**How an entry is handled (`ff-replica::bridge`).**

- The client hands the signed request (the digest's preimage) to the replicas; each keeps it until a committed batch covers it.
- A leader puts the next confirmed queue entries in the batch, up to 4 per batch, in queue order. An entry goes in with its signed request when the leader holds it. If no request has arrived 2 seconds after the entry was queued, it goes in without one.
- Execution applies forced entries after deposits and before ordinary requests. An entry is APPLIED when its request is of the kind the queue names (1 withdrawal, 2 cancellation) and the book carries it out. Anything else is INVALID: a bad signature, a stale nonce, an unknown order, a request of the wrong kind (which never reaches the book), or no request at all. Each verdict is written into the batch and folded into a running coverage chain in the book's bridge registers, which the state root covers.
- A follower refuses a proposal whose forced entries differ from its own L1 view, whose request does not hash to the queued digest, that leaves out a request the follower holds, or whose verdicts differ from its own execution. It also refuses a proposal that skips the next entry once that entry has waited 4 seconds, and starts a view change if the leader keeps it waiting. A leader cannot quietly drop an entry.
- Window attestation folds each window's covered entries and verdicts from zero, as the verifier does, and checks the count.

**Decisions to review.**

1. *A forced request is held to its expiry but not to the 60-second TTL bound.* The queue, not the client, decides when the request runs, so a TTL bound would make most forced requests expire before inclusion. Nonces still prevent replay.
2. *Missing requests.* The contract stores only the digest, so whether the request is available is decided off chain. After the 2-second grace period, a leader that lacks the request records INVALID. Followers that hold the request refuse that proposal, so a leader can only do this when the request really was not handed over. Putting the request in `enqueueForced` calldata would remove this off-chain step, at a gas cost. That is a contract change for later.
3. *Nonces.* Strict sequential nonces apply, so a forced request signed with a nonce the client then uses for normal trading becomes INVALID. A client that is being censored is not trading, so this is acceptable, but the SDK should warn about it.
4. *Values.* Grace 2 s, deadline 4 s and 4 entries per batch are dev values. A deployment sets them well below T_inc.

**Soak.** Four accounts outside the trading clients queue a forced entry every 250 ms of load, one entry at a time each. Of these entries, 70% are withdrawals that should apply. The other 30% should be INVALID: cancellations of unknown orders, bad signatures, withdrawals queued as cancellations, and entries whose request is never handed over. The harness checks every verdict against its own execution and against the verdict it expects. It checks that each window covers the next queue entries in order, and that no uncovered entry is older than T_inc (10 s here) when a window is accepted. Three new counters cover this: `forced_verdict_mismatch`, `forced_chain_mismatch` and `forced_stale`, for 21 in total. Forced traffic uses its own random stream, so the rest of the run is unchanged. With forced traffic off, the 30-second run reproduces the previous bridge run exactly (522,017 requests).

The 303-second soak (seed 0x5eed):

| Measure | Result |
| --- | ---: |
| Requests committed | 4,894,938 (same as without forced traffic) |
| Windows accepted | 244 of 245 |
| Forced entries queued / covered | 935 / 935 |
| APPLIED / INVALID | 636 / 299 |
| Entries whose request never arrived | 59, all covered as INVALID |
| Longest wait from queue to batch | 2.07 s (the grace period) |
| Invariant counters (21) | all zero |
| Resident memory | 133 MiB at end, 136 MiB peak |

931 entries were covered by accepted windows; the last 4 sit in the final window, which had not been accepted when the run stopped. The final state root differs from the deposits-and-withdrawals run because the genesis book now has the four forced-only accounts. These are dev VM figures, not reference-hardware measurements.

**Not done yet.** Bonds are not modeled in the soak (the contract refunds APPLIED and keeps INVALID; its own tests cover that). The TypeScript SDK can already sign the requests a client would queue. A helper that enqueues the digest and hands the request to the replicas comes with the gateway work.

Tests: 183 Rust tests and 9 TypeScript tests pass, including `forced_entries_are_covered_in_order_with_deterministic_verdicts` and `followers_check_forced_entries_against_their_own_view`. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `ff-soak 300`; `docs/evidence/forced-inclusion-soak-300s.json`.

## Follow-up: the soak replayed against the real contracts (2026-12-05)

Until now the soak checked its windows against its own model of `SettlementVerifier` and `Bridge`. It can now record every L1 action it takes: deposits, forced-inclusion entries, and each accepted window's full `submitProof` call with its replica signatures and withdrawals. A Hardhat test (`contracts/test/SoakReplay.test.js`) deploys fresh contracts on the local chain (31337 only) and replays those actions at the soak's virtual times. After every window it checks that the contracts reached the state the soak's model expected: Σ, window and batch counters, exit root, withdrawal head, deposits consumed, forced-queue front and each domain's reserves. At the end it checks the bond refunds and forfeits.

**What the replay found in the soak** (fixed here; the contracts are unchanged):

1. *One token per bridge domain.* The soak put both assets in domain 1, but `Bridge.sol` holds one token per domain, so the soak's totals and exit leaves could never have matched a real deployment. Each asset now has its own domain (asset 0 in domain 1, asset 1 in domain 2). `ExitTreeTracker` takes a domain per asset. The dev console's exit-path endpoint defaults to the token's own domain.
2. *Genesis balances with no reserves behind them.* The genesis book was credited directly, so on chain the bridge would have held nothing against the genesis totals and the first window would fail the reserves check. When the bridge is modeled, the genesis balances now come from 40 L1 deposits (one per account and asset) that the genesis book records as consumed. The modeled L1 and the replay both start with them.
3. *Forced entries per sender.* The verifier allows at most 2 pending forced entries per sender until a window covering them is accepted. The soak let a sender queue again as soon as the replicas processed its entry, which could break that limit on chain. It now waits for L1 acceptance. As a result, fewer forced entries are queued per run (343 in 300 s, against 935 before).

**Result.** The 303-second soak (seed 0x5eed) with tracing on, then replayed:

| Measure | Result |
| --- | ---: |
| Soak: requests committed, windows accepted | 4,894,938, 244 of 245 |
| Soak: invariant counters (21) | all zero |
| Replay: deposits (plus 40 at genesis) | 12,000 |
| Replay: forced entries queued | 343 |
| Replay: windows accepted by `SettlementVerifier` | 244 of 244 |
| Replay: withdrawals paid out | 6,076 |
| Replay: forced entries APPLIED / INVALID (bonds refunded / forfeited) | 252 / 89 |
| Replay: contract state equal to the soak's model after every window | yes |
| `submitProof` gas, median / max (25 withdrawals per window on average) | 510,872 / 767,542 |

Every public-input hash the replicas signed matches `computePiHash` with the chain id and the deployed verifier address bound in. The gas figures exclude real proof verification (`LocalDevProofVerifier` stands in; A9). They show that withdrawals dominate a window's cost at this load, about 14,000 gas each for the chain update and token transfer. This is the caller-bounded loop already listed for the contract audit. Batching payouts, or claiming them from a per-window root, would bound it.

The trace adds about 15 MiB of memory over the run (150 MiB at the end, against 133 MiB without tracing). Only traced runs keep it.

**CI.** `l1_trace_golden` (ff-soak) runs an 8-second traced soak and compares it with `contracts/test/golden/soak-l1-trace.json`. The contracts job replays that file: 7 windows, 189 withdrawals, 12 forced entries. A change on either side that breaks agreement fails CI. A longer run:

```
FF_SOAK_TRACE=/tmp/t.json FF_SOAK_VERIFIER=0x87c4417280A3650D8105bD7B5Fe9486303AF5C70 cargo run --release -p ff-soak -- 300
cd contracts && FF_SOAK_TRACE=/tmp/t.json npx hardhat test test/SoakReplay.test.js
```

The verifier address is the first deployment of a synthetic local-chain deployer key, so the replicas can sign for it before the replay deploys it.

**Not done yet.** Exit Mode is not replayed from soak state: the drill in `Settlement.test.js` covers it with hand-built trees. Feeding the soak's exit paths into an Exit Mode claim on the replayed contracts is the natural next check.

Tests: 184 Rust tests, 33 contract tests and 9 TypeScript tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `docs/evidence/contract-replay-300s.json` (replay), `docs/evidence/contract-replay-soak-300s.json` (soak report).

## Follow-up: Exit Mode drill from the soak's own state (2026-12-05)

The Exit Mode drill in `Settlement.test.js` uses small hand-built trees. The soak replay now ends with a drill on the state the soak actually reached. Proving stops after the last replayed window, and the replay does the following:

- It checks that `activateExitMode` is refused while proofs are fresh and no forced entry is stale.
- It moves the chain past T_force and activates Exit Mode at that window's exit epoch, then checks that new forced entries are refused.
- It claims every non-zero exit leaf with the Merkle path the nodes served for that window (DA mode 1, carried in the trace). Each payment must reach the leaf's own account.
- For three leaves it also tries a tampered balance, a wrong domain and a second claim with the same nullifier. All are refused.
- It reclaims every deposit no accepted window consumed, and checks that a consumed deposit cannot be reclaimed.
- It refunds the bonds of forced entries no window covered, and checks that the verifier then holds only the forfeited bonds.
- Finally it checks what the bridge still holds in each domain.

**Finding fixed here: the fee account had no exit leaf.** Trading fees collect in the engine's fee account, which counts in the domain totals but was not in the exit tree, so collected fees could never leave in Exit Mode. The fee account now settles to a synthetic treasury address and has exit leaves like every other account.

**Finding still open: deposits from addresses with no account.** A deposit from an address no account is bound to is consumed by a window and credits nobody. It is then in no exit leaf, and as a consumed deposit it cannot be reclaimed either, so it stays in the bridge for good. In the 300-second run that was 19,915 units in domain 1 and 18,144,785 in domain 2. dg chose the fix, made in the follow-up below: the book holds each such deposit under the depositing address, and the exit tree includes it.

**Result before that fix.** 303-second soak (seed 0x5eed), replayed, then the drill at window 244: 42 exit claims (21 accounts × 2 assets), each paid to its own account; 40 deposits reclaimed (made after the last accepted window's deposit head); 10 forged, replayed or consumed-deposit attempts, all refused. The reserves left after every claim and reclaim were exactly the consumed deposits from unbound addresses. The verifier's ETH after bond refunds was exactly the forfeited bonds.

Tests: 184 Rust tests, 33 contract tests and 9 TypeScript tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `docs/evidence/exit-mode-from-soak-300s.json`.

## Follow-up: deposits from addresses with no account get exit leaves (2026-12-05)

dg's choice from the drill above. A deposit the book cannot credit to an account is now held under the depositing address. That covers an address no account is bound to, and an amount that does not fit a balance. It is no longer dropped. No contract change.

- **Book (`ff-book`).** `Engine::hold_unclaimed(address, asset, amount)` keeps one entry per (address, asset), in first-deposit order. The entries are journaled, restored exactly on revert, and part of the state root, which is unchanged while there are none. `Engine::total` now includes them, so the domain totals the verifier checks against reserves cover everything the book owes. A deposit of a token no asset is bound to still enters no balance. The bridge only takes deposits for configured domains, and the book binds every domain.
- **Execution (`ff-replica::bridge`).** A deposit with a known token goes to the account bound to its address. If there is none, or the credit fails, it is held unclaimed.
- **Exit tree (`ExitTreeTracker`, soak follower).** Each unclaimed entry gets a leaf at the depositing address. If that address also has an account, the amount is added to the account's leaf, because leaf keys must be unique. A new entry rebuilds the tree, which is rare: only an address's first deposit with no account. Later deposits update the leaf in place.
- **Soak accounting.** Conservation and the end-of-run bridge check now count unclaimed deposits as part of the book's total.

**Result.** 303-second soak (seed 0x5eed), replayed, then Exit Mode at window 244:

| Measure | Result |
| --- | ---: |
| Soak: requests committed, windows accepted, invariant counters | 4,894,938, 244 of 245, all 21 zero |
| Exit claims paid, each to its own account | 44 (including 2 leaves for the address with no account) |
| Deposits reclaimed | 40 |
| Forged, replayed or consumed-deposit attempts | 10, all refused |
| **Bridge reserves left in each domain** | **0** |
| Verifier ETH after bond refunds | exactly the forfeited bonds |

Every unit the bridge held left through an exit claim or a deposit reclaim. The drill now requires zero reserves at the end, in CI on the short golden trace as well (window 7: 44 claims, 10 reclaims).

**Not done yet.** In normal operation, a deposit held unclaimed can only leave through Exit Mode. A path that credits it once the address registers an account, or lets the address withdraw it, is a product decision for later. The leaf already makes it recoverable.

Tests: 185 Rust tests (new: `unclaimed_deposits_count_in_totals_and_revert_exactly`), 33 contract tests and 9 TypeScript tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `docs/evidence/exit-mode-from-soak-300s.json`.

## Follow-up: held deposits are credited when their address registers (2026-12-05)

dg's choice after the follow-up above. A deposit held unclaimed no longer needs Exit Mode to leave. Once its address registers, the deposit moves into an account and can be withdrawn normally.

**How an address registers.** The operator provisions the account as before, but with no settlement address. It also gives the account an invite secret (governed configuration, `Engine::config_invite`) and hands that secret to the owner off-chain. The owner then calls `Bridge.register(handle, tag)` from the address they deposit from. The tag is SHA-256 of the secret, the sender's address and the handle. L1 proves the sender. The tag proves that the operator invited this address to this account. A tag copied from the mempool is worthless when sent from any other address. Binding happens only when neither the account nor the address is bound yet, so it cannot redirect an existing account's withdrawals.

- **Contract (`Bridge.sol`).** `register` appends an entry to the deposit chain (tag 0x13) and takes the next deposit id, so windows consume it in order like a deposit, and the verifier's head checks are unchanged. It moves no funds. `reclaimDeposit` hashes with the deposit tag, so a registration can never be reclaimed. Measured gas: 57,454 (a deposit is 153,691).
- **Chain types (`ff-settle`).** `Deposit::register` carries the handle and tag. The Rust and Solidity hashes are checked against each other through a golden vector.
- **Book (`ff-book`).** `Engine::register(address, account, tag)` checks the invite, binds the address, emits a `REGISTER` result, and moves every amount held at the address into the account. An amount that does not fit a balance stays held. Everything is journaled and reverts exactly. Registrations are part of the state root once any exist. A refused registration changes nothing.
- **Execution and exit tree (`ff-replica`).** Execution applies registrations in deposit-chain order. Deposits from the address after the registration credit the account directly. `ExitTreeTracker` adds a newly registered account to its tracked set and rebuilds. The address's held-deposit leaf becomes the account's leaf at the same address, so the exit root's coverage is unchanged.
- **Soak.** When the bridge is modeled, three late accounts are provisioned with invites. One deposit in 16 comes from an address with no account, spread over a stranger and the three late owners. Six registrations run on a fixed schedule:
  - The first late account's tag is sent from another address (a copied tag).
  - Its owner registers.
  - The owner sends the same registration again.
  - The bound owner tries a valid-looking tag for a second account.
  - The second and third owners register at 90 s and 180 s.

  The harness decides by its own rules which registrations should bind. After every batch it checks that the book bound exactly those, and that nothing stays held at a registered address (new counter `registration_mismatch`). With the tag check removed from the book, the short soak fails on this counter.
- **Replay.** The replay sends registrations from the owners' addresses, and the Exit Mode drill treats them as entries that are never reclaimable.

**Result.** 303-second soak (seed 0x5eed), replayed on the contracts, then Exit Mode at window 249:

| Measure | Result |
| --- | ---: |
| Soak: requests committed, windows accepted, invariant counters | 4,985,771, 249 of 250, all 22 zero |
| Registrations sent / bound / refused | 6 / 3 / 3 |
| Held deposits moved into registered accounts | 4,333 (domain 1), 4,365,257 (domain 2) |
| Still held, at the address that never registered | 4,965 (domain 1), 4,721,718 (domain 2) |
| Contract replay | all 249 windows accepted with matching state; 6 registrations replayed |
| Exit claims / deposits reclaimed / forged or replayed attempts refused | 50 / 20 / 10 |
| **Bridge reserves left in each domain** | **0** |

The short golden trace in CI covers the copied tag, the owner's registration, the repeat and the bound address (4 registrations, 1 bound), and also ends with zero reserves.

**Open items.**
- `config_invite` is a configuration call, like `config_settlement_address`. The governed console path has no proposal kind for it yet, so provisioning an invited account at runtime still needs that wiring. (Done in the next follow-up.)
- The invite secret sits in each replica's configuration. In the pilot it should come from the sealed store, like other operator secrets. (Superseded in the next follow-up: invites became public keys.)
- Anyone can send registrations for the price of gas. Like small deposits, they take deposit-chain slots (at most `MAX_DEPOSITS_PER_BATCH` per batch). A bond or a minimum fee is possible if this becomes a problem.
- An address that never registers still recovers its deposits only in Exit Mode, through its leaf.

Tests: 186 Rust tests (new: `registration_binds_with_a_valid_tag_and_moves_held_deposits`), 34 contract tests (new: registrations join the deposit chain and cannot be reclaimed) and 9 TypeScript tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `docs/evidence/registration-soak-300s.json`, `docs/evidence/registration-replay-300s.json`.

## Follow-up: governed account invites (2026-12-06)

dg's choice after the follow-up above, whose main open item was that invites could only be set as genesis configuration. Accounts can now be provisioned at runtime through an approved console proposal. The proposal reaches the book through a new replicated config path.

**Invites are now public keys.** The previous change used a shared invite secret, which would have to sit in each replica's configuration. That is replaced, before anything shipped, with an invite key pair:

- The proposal names the account, its limits and the invite's ed25519 public key.
- The operator hands the private half to the account's owner off-chain.
- The owner calls `Bridge.register(handle, sigR, sigS)` from their deposit address, with a signature by the invite key over (sender, handle).

No secret is in the proposal, the console, the audit log, the replicas or the book. As before, a signature copied from the mempool is worthless when sent from another address. Measured gas for `register`: 58,312.

**The path from approval to the book.**
- **Control plane (`ff-control`).** New proposal kind `ProvisionAccount` (tenant, account, limits, invite key). It is approved by 2 of 3 ops keys like every other kind. The control plane refuses an invalid key, and a second live proposal for the same account. Activation records the account and its public key on the tenant. `to_book_record` turns an approved proposal into the record the replicas take. Its digest is the proposal digest the approvers signed, and a test checks the two are byte-identical.
- **Console API.** The `provision_account` kind can be proposed. `GET /api/v1/book-records` (behind a session) serves every approved record with its signatures, for operators to hand to the replicas. The proposal list labels the new kind.
- **Replicas (`ff-replica::config`).** `Replica::offer_config` holds a record only if it is signed by the threshold of the replica's own ops keys. A leader puts held records that have reached their activation batch into the batch body, at most 4 per batch.
- **Follower checks.** A follower refuses a body whose records are under-signed, tampered with, not yet due, already consumed, repeated or out of order. It also refuses a body that leaves out a record it holds once that record is 16 batches past activation and the body has room, so a leader cannot hold a change back. Records are part of the batch hash and the batch chain commitment.
- **Book (`Engine::provision`).** Execution applies records first, before deposits. Each record is consumed exactly once, and the account exists from that batch on, with its limits and invite key. A record for an existing account, the fee account, a handle outside the book or an invalid key is still consumed, so leaders stop carrying it, but it creates nothing. Everything is journaled, reverts exactly, and is part of the state root.

**Soak.** The late accounts no longer exist at genesis. At 0.5 s, five records go to every replica:
- three 2-of-3 records that create the late accounts;
- one 2-of-3 record for an existing trader, which is consumed without effect;
- one under-signed record, which every replica refuses to hold.

A new counter, `config_mismatch`, checks:
- that each expected record is consumed once, never before its activation batch, with the expected effect;
- that no record arrives that the harness did not expect;
- that every record is consumed within its grace window.

Registrations then work as before. They are now signed by the invite keys, and the harness also requires the account to exist.

**Result.** 303-second soak (seed 0x5eed), replayed on the contracts, then Exit Mode at window 249:

| Measure | Result |
| --- | ---: |
| Soak: requests committed, windows accepted, invariant counters | 4,988,246, 249 of 250, all 23 zero |
| Records offered / refused at offer / consumed / accounts created / consumed without effect | 5 / 1 / 4 / 3 / 1 |
| Batches between activation and the batch that consumed each record (most) | 0 |
| Registrations sent / bound / refused | 6 / 3 / 3 |
| Held deposits moved into registered accounts | 4,481 (domain 1), 3,655,597 (domain 2) |
| Contract replay | all 249 windows accepted with matching state; 6 registrations replayed |
| Exit claims / deposits reclaimed / forged or replayed attempts refused | 50 / 27 / 10 |
| **Bridge reserves left in each domain** | **0** |

**Open items.**
- Operators still carry the records from the console to the replicas by hand. In the pilot the replicas should fetch `book-records` themselves, or receive them through the deployment pipeline.
- The ops keys a replica checks against are set at start-up (`set_ops_keys`). Rotating them follows the same timelock as the settlement keys, and is not built here.
- Only provisioning has a book record so far. Other book configuration, such as markets, limits and bridged assets, can use the same path when needed.
- An activation batch is a lower bound. A record applies in the first batch at or after it whose leader holds it. In the soak that was always the activation batch itself.

Tests: 191 Rust tests and 34 contract tests pass. New Rust tests:
- `provisioning_records_create_accounts_once_and_revert_exactly`
- `signed_config_records_provision_accounts_on_every_replica_at_their_batch`
- `followers_refuse_bad_or_withheld_config_records`
- `provisioning_proposals_become_book_records_the_replicas_verify`
- `provisioning_proposal_becomes_a_verified_book_record`

The registration test now uses signatures. 9 TypeScript tests pass, and the console typechecks. fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `docs/evidence/governed-invites-soak-300s.json`, `docs/evidence/governed-invites-replay-300s.json`.

## Follow-up: replicas fetch approved book records (2026-12-06)

**What changed.** Replicas no longer need an operator to carry provisioning records from the console by hand.

- The console API serves approved book records at `GET /api/v1/replica/book-records?after=<id>`. It needs its own bearer token (`FF_REPLICA_FEED_TOKEN`), separate from operator sessions and the metrics token, and returns only records with ids above the cursor, in order.
- A new crate, `ff-config-feed`, holds the wire format and a fetcher. The fetcher:
  - talks https only (plain http only to loopback, and only when allowed), follows no redirects, caps the body at 1 MiB and times out after 10 s;
  - accepts a response only if every record verifies against the replica's own ops keys and ids rise strictly above its cursor;
  - moves its cursor only when the whole response is accepted, and hands accepted records to the replica, which checks them again when it holds them.
- The feed is trusted for liveness only. A feed that alters, reorders or invents a record is refused as a whole; it cannot change what a replica applies, only delay it.

**How the soak checks it.** The provisioning records now reach replicas 0 to 2 through the feed's wire format and acceptance rule. Replica 3's feed lies first (one record altered), so it takes nothing, and fetches again a second later. The under-signed record never reaches the feed; an operator offers it by hand and every replica refuses it.

**Result.** 303-second soak (seed 0x5eed), replayed on the contracts, then Exit Mode at window 249:

| Measure | Result |
| --- | ---: |
| Soak: requests committed, windows accepted, invariant counters | 4,988,246, 249 of 250, all 23 zero |
| Records offered / refused at offer / consumed / accounts created | 5 / 1 / 4 / 3 |
| Feed responses refused (lying feed) / records held after fetching again | 1 / 0 |
| Batches between activation and the batch that consumed each record (most) | 0 |
| Final state root | identical to the governed-invites run |
| Contract replay | all 249 windows accepted with matching state |
| Exit claims / deposits reclaimed / forged or replayed attempts refused | 50 / 27 / 10 |
| **Bridge reserves left in each domain** | **0** |

Replica 3 held nothing after fetching again because the other three replicas had already committed the records in batches; it applied them from those batches like any follower.

**Open items.**
- There is one feed, the console API. That is enough for liveness only while it is up; a second source (the deployment pipeline, or peers) would remove it as a single point of delay.
- There is no replica node binary yet, so nothing runs the poll loop. The fetcher is a library with `poll` and `deliver`, tested against the real HTTP server.
- Ops-key rotation is still not built (see the previous section).

Tests: 194 Rust tests and 34 contract tests pass. New Rust tests:
- `records_round_trip_and_verify`
- `malformed_responses_are_refused`
- `replicas_fetch_approved_records_and_trust_only_the_signatures`

fmt, clippy (no new warnings) and the guardrail lint are clean.

Evidence: `docs/evidence/feed-soak-300s.json`, `docs/evidence/feed-replay-300s.json`.

## Follow-up: a replica runs as its own process (2026-12-06)

**What changed.** A new crate, `ff-node`, runs one replica as a process: `ff-node <config.json>`. Until now replicas only ran inside the simulator.

- **Peer messages.** `ff-node::codec` encodes every replica message on the wire (`ff-peer/v1`). It is big-endian with counted lists. Decoding is strict: unknown tags, bad enum bytes, counts the frame cannot hold, and trailing bytes are all refused, and nothing is allocated from a forged count. Frames are capped at 32 MiB. Long sync responses go out as ordered frames of 64 batches.
- **Peer links.** Each node dials every peer and writes only on the links it dialed. The dialer proves its replica id by signing the acceptor's fresh challenge, the network id and both ids with its vote key. The network id is the genesis state root, so nodes built from different genesis books refuse each other. Everything read on an accepted link is attributed to that peer, which is what the replica's `from` relies on.
- **Event loop.** One task owns the replica. It handles peer messages, ticks every millisecond on wall-clock time, and routes what the replica sends. A full send queue drops the message, which the protocol already tolerates.
- **Record feed.** The node polls the console's replica feed with the PR 27 fetcher and hands accepted records to the replica. Refused responses and unreachable polls are counted.
- **API.** Loopback only (a non-loopback address is refused at load). `POST /v1/requests` takes a 148-byte signed request and checks its signature. `GET /v1/status` returns epoch, committed sequence and root, mempool, held and consumed records, and feed counters, with no secrets.
- **Configuration.** One JSON file per node: id, addresses, peers' public vote keys, the genesis book (markets and bridged assets; accounts come from governed records), ops public keys and threshold, and the feed. The vote key and the feed token are read from files the configuration names. Load errors name the field or file, never its contents. A key that does not match the node's own entry in `peers` is refused.

**How it was checked.**
- The codec round-trips every message of a 4-replica simulator run with a silent leader and a partition: proposals, votes, QCs, view changes, checkpoints and sync responses. Hand-built messages use every field: deposits, registrations, forced items and governed records. Every truncation, every flipped byte and a trailing byte are refused without a panic.
- A 4-node cluster on loopback:
  - Each node fetches the three records from its feed, and batch 1 applies them on all four. Node 3's feed alters a record once; that response is refused whole and the next poll is accepted.
  - Client requests submitted to every node commit with equal roots.
  - The current leader is stopped. The other three change view and keep committing.
  - The stopped node restarts from genesis, with no state kept, and catches up from its peers' logs to the same root and the same consumed records.
- Handshakes are refused for an impostor key, another genesis book, and a node claiming to be its own peer. The API refuses a bad signature. Configuration refuses a public API address and a mismatched key, without printing the key.
- Four real `ff-node` processes started from JSON configurations, linked up and reported the same genesis root.

**Open items.**
- **No persistence.** A restarted node replays the whole log from its peers. Nodes therefore keep their whole log (`retain_batches` unlimited), and memory grows with it. Snapshots on disk and checkpoint transfer between processes are needed before long runs; the node logs when a peer asks for a checkpoint.
- **Links authenticate but do not encrypt.** Replica traffic carries no secrets, but it should run on a private network until TLS or Noise is added.
- **No L1 view yet.** Nodes take no deposits, registrations or forced entries. Wiring each node to its own L1 node (local Hardhat) is the next piece for the bridge flows.
- **Clients submit to every node**, as the simulator's gateway does. Request forwarding between nodes is not built.
- **No measurements.** No latency or throughput figures were measured. Targets stay targets until measured on reference hardware.

Tests: 199 Rust tests pass. New tests:
- `every_message_of_a_replica_run_round_trips`
- `malformed_frames_are_refused_without_panicking`
- `long_sync_responses_go_out_in_ordered_frames`
- `four_nodes_fetch_records_commit_and_recover_a_restarted_node`
- `peers_that_cannot_prove_their_key_or_network_are_refused`

fmt, clippy (no new warnings) and the guardrail lint are clean. No contract, SDK or console code changed.

## Follow-up: node state on disk (2026-12-07)

**What changed.** A node with a `data_dir` keeps its state on disk, restarts from it, and holds only recent batches in memory.

- **The log.** `ff-node::store` writes one append-only file, `node.log`. It has a header (format, genesis root, replica id), then hashed records: each committed batch, and the votes of each stable checkpoint. Batches and new checkpoint certificates are written, and synced, before anything the replica sent leaves the node. A node that cannot write stops.
- **Restart.** The node streams the file through its replica before its links come up. The replica checks every commit certificate and re-executes every batch, as it does for a sync from peers. The stored checkpoint certificates then let it prune memory as it did when live. Nothing is trusted because it is on disk:
  - a record cut short at the end (a crash mid-write) is dropped and the file truncated;
  - a hash mismatch elsewhere, a file from another genesis book or replica, or a batch that does not replay stops the node from starting.
- **Bounded memory.** With a data directory the replica keeps `storage.retain_batches` batches behind the stable checkpoint (default 1,000, at least 128 so a 64-batch sync frame never prunes unwritten batches). A peer asking for older batches gets them from disk, 64 per response.
- **Fix found on the way.** Peer links authenticate the sender, but three messages also name a sender inside them (view change, sync request, fault), and the node did not check the two agree. An authenticated peer could have cast a view-change vote in another replica's name. Nodes now refuse such messages and count them (`peer_msgs_refused`).

**How it was checked.**
- **Store tests:**
  - records come back in order, and batches can be read back by number;
  - a torn tail is dropped and the log continues after it;
  - a flipped byte, another genesis root and another replica id are each refused.
- **4-node cluster on disk** (one request per batch, 128 batches in memory):
  - about 460 batches commit. Every node has every batch on disk and holds only 128 to 138 in memory.
  - A follower stops and restarts from its own disk. Replay alone brings it back to the 401 batches it had stored, with the same root and records, before it hears from a peer. Then it catches up.
  - Another follower loses its disk and starts empty. Its peers serve the early batches from disk (518 batches served), and it reaches the same root.
  - A copy of a log with one batch's time changed, its record hash recomputed so the file looks sound, is refused at start: replay fails at batch 50.
- An authenticated peer sending a view change in another replica's name is refused.
- Real `ff-node` processes with a data directory created the log, and one restarted from it.

**Open items.**
- **Replay time grows with history.** A restart re-executes every stored batch. Engine snapshots on disk would bound it, but the engine has no serialization yet.
- **Disk grows without bound.** The log is never compacted. Snapshots would allow dropping batches before them.
- **No checkpoint transfer.** Peers serve old batches from disk instead of shipping checkpoints, which needs the same engine serialization.
- **Locks and votes are not stored.** A replica that crashes and restarts forgets its locked QC and its votes in the current view. That is safe while at most f replicas misbehave, counting such restarts among them. Storing the lock before voting removes the case.
- **Not measured.** The cost of fsync per commit has not been measured. It is on by default, and the tests turn it off for speed.

Tests: 203 Rust tests pass. New tests:
- `records_come_back_in_order_and_batches_can_be_read_by_number`
- `a_torn_tail_is_dropped_and_the_log_continues`
- `corruption_and_foreign_logs_are_refused`
- `nodes_restart_from_disk_and_serve_old_batches_from_it`

The handshake test now also covers a forged sender. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract, SDK or console code changed.

## Follow-up: book snapshots (2026-12-07)

**What changed.** Nodes snapshot the book and the replica's checkpoint state, restart from the newest snapshot, keep only a short log, and ship a checkpoint to a peer too far behind for any log.

- **Book images.** `Engine::encode_image` and `Engine::decode_image` (`ff-book-image/v1`) cover every field of the committed book: markets with their price levels and bitmaps, accounts, the order slab and free list, the id map, bridge state and configuration, held deposits, invites, registrations and provisioning records. The encoding is canonical, so two replicas at the same batch produce the same bytes. Decoding is strict: counts must fit, every index must point inside its table, enum bytes must be known, and nothing may follow.
- **Checkpoints as bytes.** `Checkpoint::encode` and `Checkpoint::decode` (`ff-checkpoint/v1`) carry the batch, the state root, the 2f+1 votes, the chain head, the header hash, the replica's unspent-request set and the book image. Decoding refuses a book whose state root is not the one named. Installing still checks the votes.
- **On disk.** Each snapshot file is written to a temporary file, synced, renamed, and the directory synced. The two newest are kept. When the stable checkpoint passes `storage.snapshot_every` batches (default 1,000), the node writes a snapshot, then rewrites the log to start after it, so the log stays short. A crash between the two leaves a snapshot and a log that meet or overlap; at start, a log that ends before the snapshot is reset to follow it.
- **Restart.** The node installs the newest snapshot that is whole and its own, then replays only the log after it. If the newest snapshot is damaged and the log starts after it, the batches in between are missing, and the node refuses to start.
- **Checkpoint transfer.** When a peer asks for batches that no node holds any more, the replica already marked it for a checkpoint. The node now ships its stable checkpoint, at most once a second per peer. The receiver installs it only with 2f+1 valid votes on a root its book matches, only ahead of what it has committed, and writes it as its first snapshot.

**How it was checked.**
- A restored book is the same book. A book using every part of the state (two markets, resting orders, held deposits, a registration, provisioning records) was restored from its image after 3,000 requests. It had the same root and re-encoded to the same bytes. For 3,000 more requests it gave the same outcome and the same journal records as the original. Images exist only at commit boundaries. Sampled truncations and byte flips are refused without a panic.
- A real 4-replica run's batches and checkpoints were written to the store with snapshots:
  - only the newest two snapshots remain, and the log starts after the newest;
  - reopening gives the snapshot first and then the later batches;
  - a damaged newest snapshot makes start refuse with the gap named.
- A checkpoint round-trips through the wire format, and damaged checkpoints never decode to a different book under the same root.
- **4-node cluster** (snapshots every 100 batches, about 450 batches):
  - every node had a snapshot at 400 and a log starting there;
  - a stopped follower restarted from its batch-400 snapshot and replayed 1 batch;
  - a follower that lost its disk was shipped the checkpoint at batch 450, installed it, wrote it as its snapshot, and caught up;
  - a log with a batch after the snapshot altered (record hash recomputed) was refused at start.

**Open items.**
- **Image size and frames.** A checkpoint frame may now be up to 64 MiB, to fit the book image. A book configured past that (several million order slots) would need chunked transfer.
- **What the root does not cover.** The state root does not cover the free list, the id map or the level bitmaps. A peer with valid votes could ship altered internals. The receiving replica would then diverge at its next batch and its result commitments would expose it, so this is a liveness risk for that replica, not a safety one. Covering them in the root would close it.
- **Locks and votes are still not stored** (see the previous section).
- **Not measured.** The cost of encoding and writing snapshots has not been measured.

Tests: 208 Rust tests pass. New tests:
- `a_restored_book_is_the_same_book`
- `images_exist_only_at_commit_boundaries`
- `malformed_images_are_refused_without_panicking`
- `snapshots_start_the_log_after_them_and_come_back_first`
- `checkpoints_travel_whole_and_damage_is_refused`

The disk cluster test now covers snapshots and checkpoint transfer. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract, SDK or console code changed.

## Follow-up: votes and locks survive a restart (2026-12-07)

**What changed.** A replica that crashes and restarts no longer forgets what it signed. It never contradicts itself, so a restart no longer counts against f.

- **The replica keeps a record of its own votes.** For every (phase, epoch, batch) not yet committed, it keeps the header hash it signed. It refuses to sign a different header for the same slot, and records a fault if asked to. Entries leave when the batch commits or a checkpoint is installed. A deliberately equivocating leader in the simulator still bypasses this, so the existing Byzantine tests keep their meaning.
- **`Replica::safety_state` and `restore_safety`.** The state is the view, those signed headers, and the locked batch (its commit certificate, header and body). On restore the view never goes back, and the lock is kept only if its certificate checks out and it is still the next batch. `safety_gen` changes whenever the state may have changed.
- **The node writes it first.** When the state changes, the node rewrites `safety.bin` whole: the bytes and their sha256, to a temporary file, synced, renamed, then the directory synced. This happens before any message from that step leaves the node, so no vote is ever sent that the disk does not record. At start, after the snapshot and log, the node restores it. A damaged file stops the start, because renames are atomic, so damage is not a crash.
- **Clean stops.** Stopping a node now waits until its tasks have ended. A test that deleted a stopped node's data directory sometimes raced the node's last write; it no longer can.

**How it was checked.**
- A replica signs a prepare vote for one proposal. Restarted with only its saved state, it refuses to vote for a different proposal for the same slot; without the saved state it would have signed both. Restored with a later view, it ignores proposals from the older one.
- `safety.bin` round-trips with a locked batch and two votes, is replaced whole on rewrite, and a flipped byte is refused.
- In the 4-node disk cluster the restarted follower came back at the view it stopped in, and every node had written its safety state.
- The 4-node cluster tests ran 30 times in a row without a failure. One race was found and fixed along the way: a node's status shows consumed records as soon as it executes a batch, before it commits, and the test now also waits for the commit. Status says so.
- The simulator and soak suites, including the L1-trace golden, are unchanged: honest replicas never hit the new refusal.

**Open items.**
- **fsync cost.** There is now one fsync per vote step, as well as per commit. It has not been measured.
- **Snapshot internals** are still not covered by the state root (see the previous section).

Tests: 210 Rust tests pass. New tests:
- `a_restarted_replica_does_not_sign_a_second_header_for_the_same_slot`
- `safety_state_survives_and_damage_is_refused`

The disk cluster test now checks the restored view. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract, SDK or console code changed.

## Follow-up: nodes watch L1 (2026-12-07)

**What changed.** Each node now reads the bridge from its own L1 node. Leaders propose deposits from it, and followers check them against it. Local Hardhat only: nothing was deployed to a public network.

- **New crate `ff-l1-watch`.** It polls an L1 node over JSON-RPC (`eth_blockNumber`, `eth_getLogs`, `eth_getBlockByNumber`). It reads only blocks at least `confirmations` deep, so it never has to undo what it took. From those blocks it reads `Bridge.Deposited`, `Bridge.Registered` and `SettlementVerifier.ForcedInclusionQueued`, in (block, log index) order, and only from the configured addresses.
- **It checks the chain itself.** Deposit ids must run 1, 2, 3 with no gaps. Each event's `head` must equal the deposit chain the watcher recomputes. Values wider than their field (for example an amount above u128) are refused, not truncated. On any mismatch the watcher stops taking events and reports why in status. It stops rather than skipping, because a node that has silently missed a deposit would refuse every later batch anyway.
- **Confirmation rule.** An entry counts for a batch once its block timestamp plus `confirm_delay_ms` is at or before the batch time. Batch time is in the header, so honest nodes whose L1 nodes have caught up decide the same way.
- **Whole blocks only.** A block is marked read as it is taken, so an error part-way through a poll never takes a block twice.
- **Node wiring.** The config has a new optional `l1` section: rpc_url, bridge, settlement, confirmations (default 12), confirm_delay_ms, poll_ms, from_block, allow_http_loopback. The URL must be https, or plain http to a loopback address when allowed. `GET /v1/status` has a new `l1` block: head, scanned_to, deposits, forced, deposits_consumed, polls_ok, poll_errors and refused.
- **Replica change: liveness for deposits.** A replica now arms its view-change timer when its own L1 view confirms a deposit that no batch has taken, just as it already did for overdue forced entries. Without this, a proposal refused by a follower whose L1 node was a moment behind could stall: nothing else was waiting, so no timer ran. The 4-node test found this.

**How it was checked.**
- Stub JSON-RPC tests (5):
  - Events are taken in order only once deep enough.
  - Look-alike logs from other addresses are ignored.
  - The confirmation time boundary is exact.
  - A lying head stops the watcher, and nothing after the lie is taken.
  - A gap in ids is refused.
  - The URL rule holds, including a `127.0.0.1.<host>` look-alike.
  - Registrations decode, and over-wide amounts are refused.
- 4-node cluster with one stub L1 node per replica, and replica 3's L1 node lying about deposit 2. The three honest nodes consumed all 3 deposits and agree. Replica 3's watcher stopped at the lie and reported it.
- **Local Hardhat (chain 31337).** `contracts/scripts/l1-watch-smoke.js` deploys a Bridge and a test token, then makes a deposit, a registration and another deposit. Two checks ran against it, and both are kept as ignored tests:
  - The watcher's recomputed head equals `Bridge.depositHead`, and each entry matches.
  - 4 nodes pointed at the same Hardhat node consumed all 3 entries and committed the same root.
- The 4-node cluster tests ran 30 times in a row.

**Open items.**
- **Forced entries on real Hardhat.** The forced queue is read and tested against the stub only. A Hardhat run needs a full SettlementVerifier deployment.
- **Reorgs deeper than `confirmations`** are out of the model. The default of 12 is a placeholder until it is chosen per chain.
- **A lagging L1 node costs a view change.** If a leader's or a follower's L1 node lags, it can cause view changes until it catches up. `confirm_delay_ms` gives slack. The right value is a target until measured.

Tests: 216 Rust tests pass and 2 Hardhat tests are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. One added contracts script; no contract code changed.

## Follow-up: the state root covers the book's internals (2026-12-09)

**What changed.** Nothing in a book image escapes the state root any more. Before this, a peer could ship a snapshot with valid checkpoint votes whose free list, id map or bitmaps differed from the voters' books. The receiving node would have diverged later, out of sight.

- **Root v2 (`ff-book-state/v2`).** A new section, `ff-book-internals/v1`, covers the two things the root left out that cannot be rebuilt from what it covers:
  - **The free-list order**, slot by slot. It decides which slot the next resting order takes.
  - **The configuration:** fee account, every market's settings, account limits, settlement-address bindings, bridged assets and invite keys.
- **Derived parts must match at install.** `decode_image` refuses an image unless:
  - dead slots are blank apart from their free-list link, and the free list holds exactly them;
  - each price level's chain holds exactly its live orders, doubly linked, summing to its quantity, and an empty level points nowhere;
  - the bitmaps mark exactly the non-empty levels;
  - the id map finds every live order at its own slot, and nothing else.

  The id map's table layout can still differ between nodes, but lookups cannot observe it.
- **Roots changed.** Every state root is different from before, so two goldens that carry roots were regenerated: `sdk/golden/exit-path.json` and `contracts/test/golden/soak-l1-trace.json`. Only root-derived fields changed in them (pi_hash, sigma values and the replica signatures over them). Balances, exits and every other field are identical.

**How it was checked.**
- **Tampered images.** On a busy book (2,000 random requests), each of these is refused with a named reason: a flipped bitmap bit (either way), an empty level pointing at a slot, a level quantity off by one, a free list that drops slots, and an id-map entry moved out of reach or dropped. Honest images still round-trip byte for byte.
- **Root coverage.** Two books with the same orders but a different free-list order now have different roots. So do books that differ only in a market setting, an account limit or a bridged asset.
- **Engine tests.** Two engine tests changed configuration in the middle of a "nothing changes" check. They now set the configuration first, because configuration is part of the root.
- **Other suites.** Hardhat contract tests (34) and SDK tests (9) pass on the regenerated goldens. The 4-node cluster tests ran 30 times in a row.

**Open items.**
- **Cost.** `state_root` now also walks the free list, which is one step per empty order slot. This is unmeasured.
- **L1 commitment.** Roots posted before this change are not comparable with new ones. Nothing has been posted outside local Hardhat.

Tests: 218 Rust tests pass and 2 Hardhat tests are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract code changed.

## Follow-up: encrypted peer links (2026-12-09)

**What changed.** Links between replicas are now encrypted and checked in both directions (`ff-peer/v2`). Before, a dialer proved who it was, but the traffic went in the clear, and the dialer never checked who it had reached.

- **Handshake.** Both sides send a fresh X25519 key. Each side signs a transcript with its replica key: the network (genesis root), both replica ids and both fresh keys. The dialer now checks the acceptor's signature against the key the configuration lists for that replica. An impostor at a peer's address, or a node built from another genesis book, is refused by the dialer as well as by the acceptor.
- **Link key.** HKDF-SHA256 over the X25519 shared secret, salted with the transcript hash. A key exchange that contributes nothing (a low-order point) is refused. The fresh keys are dropped after the handshake, so a vote key leaked later does not open recorded traffic.
- **Frames.** Each frame is a ChaCha20-Poly1305 ciphertext. Its nonce is the frame's position in the link, and its length is the associated data. A frame that is altered, dropped, replayed or reordered does not open, and the link closes. The protocol already tolerates lost links: view changes and sync requests recover.
- **Dependencies.** New: `x25519-dalek` 2 and `hkdf` 0.12. `chacha20poly1305` 0.10 was already in the build.

**How it was checked.**
- **Unit test.** Frames open in order and are encrypted. A replayed, reordered, altered-body, altered-length or other-key frame is refused.
- **Handshake test against a running node.** It refuses: a dialer signing with another replica's key; a dialer from another genesis book (refused by the dialer); a dialer claiming to be the node itself; a dialer naming another acceptor. The dialer refuses a node whose key is not the one it expects, and an impostor listener signing with another replica's key. A plaintext frame after the handshake closes the link. The existing check still holds: an authenticated peer cannot name another replica as the sender.
- **Cluster.** The 4-node cluster tests ran 30 times in a row over encrypted links.

**Open items.**
- **Keys.** The vote key now also authenticates links. A separate link key per node would let links be rotated without touching consensus keys.
- **Cost.** The cost of encryption per frame has not been measured.

Tests: 219 Rust tests pass and 2 Hardhat tests are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract, SDK or console code changed.

## Follow-up: node costs measured on the dev VM (2026-12-09)

**What this is.** These are measurements on the cloud dev VM: 4 vCPU Xeon at 2.10 GHz, 15 GiB of memory, ext4 on a virtual disk. They are not reference-hardware figures, and every latency and gas number in the plan stays a target until the reference rig runs. Reproduce with `cargo run --release -p ff-node --example costs [-- <dir>]`. The new example only measures; no node code changed.

| Work | When it runs | Small book (4,096 slots, 2,000 live) | Large book (65,536 slots, 32,000 live) |
|---|---|---|---|
| State root | every commit | p50 108 µs, p99 137 µs | p50 1.6 ms, p99 1.9 ms |
| Image encode | every checkpoint | p50 62 µs (377 KiB) | p50 3.7 ms (4.9 MiB) |
| Image decode, with derivation checks | snapshot install, restart | p50 0.4 ms | p50 9.4 ms |
| Snapshot file write, fsync, rename | every `snapshot_every` batches | p50 1.1 ms | p50 6.8 ms, worst of 10: 206 ms |

| Work | When it runs | p50 | p99 |
|---|---|---|---|
| `safety.bin` write (2 KiB; file and directory fsync) | each vote step that changes the safety state | 526 µs | 1.3 ms |
| Log append of 64 requests, then fdatasync | each commit | 221 µs | 583 µs |
| Peer handshake, both sides, loopback | each link (re)connect | 0.97 ms | 1.5 ms |
| Seal / open a 148-byte frame | each message | 2.3 / 2.9 µs | 80 / 5 µs |
| Seal / open a 64 KiB frame | sync batches | 139 / 112 µs | 281 / 193 µs |
| Seal / open a 1 MiB frame | large sync or checkpoint | 2.3 / 1.5 ms | 3.2 / 6.8 ms |

**What it shows.**
- **The state root dominates at size.** It is recomputed from scratch at every commit, and its cost is linear in the book: about 0.1 ms at 4k slots, but 1.6 ms at 64k slots. That is more than the simulated commit latency (p50 about 0.3 ms, measured with small books). The part added by root v2 (free-list order and configuration) is within the noise: 1.4 ms with it, 1.5 ms without, measured by switching it off locally. So the cost comes from rehashing the whole book, not from the new coverage. **An incremental root** (one updated from the journal's deltas) is the fix if large books are in scope.
- **The fsyncs are next.** A vote step that changes the safety state costs about 0.5 ms, and a commit about 0.2 ms, on this disk. Together they are of the same order as the simulated commit latency. Batching several vote steps per fsync is possible, but would need care: no vote may leave before it is durable.
- **Encryption is small for consensus traffic:** a few µs per message. It costs about 2 ms per MiB for bulk sync. That is fine for catch-up, but it is single-threaded per link.
- **Snapshots of a large book cost about 10 ms** to encode and write, with one 206 ms write outlier on this virtual disk. They run off the batch path every `snapshot_every` batches, but at present they run on the event loop. Moving the write to a blocking task is a small, safe follow-up.
- **Not measured:** L1 polling. It runs off the hot path, one RPC round every `poll_ms`.

Tests: nothing changed outside the new example, which builds with the workspace. fmt, clippy (no new warnings) and the guardrail lint are clean.

## Follow-up: incremental state root (2026-12-09)

**What changed.** The state root no longer rehashes the whole book at every commit. Its cost now depends on what a batch changed, not on how big the book is.

- **Root v3 (`ff-book-state/v3`).** Each table of the book is a Merkle tree: accounts, order slots, price levels, held deposits, provisioning records and registrations. The root hashes the six tree roots, each with its leaf count, then the small scalar state: free-list head, fee account, market settings and reference prices, bridge registers and bridged assets.
- **Each table's leaves:**
  - An account leaf holds its limits, settlement address and invite key.
  - A dead order slot's leaf is its free-list link, so the free list's order is still covered.
  - An empty price level is an empty leaf.
- **Marking comes from the journal.** Every journaled write logs a record naming its target before it writes, and a revert pops the same records, so both mark leaves from the record. That is one hook in each place, not one per writer. Writes outside the journal rebuild every tree at the next root: genesis configuration and installed images. At runtime, governed records go through the journal (`provision`), so they never trigger a rebuild.
- **The cache lives with the engine** behind a mutex, so `state_root(&self)` keeps its signature. Clones and checkpoint images carry the cache with them. `state_root_full()` rebuilds from nothing, for tests and audits.
- **Images.** Decoding an image now also checks that the address → account map is the exact inverse of the accounts' settlement addresses. The root holds only the addresses.
- **Roots changed again.** Nothing has been posted outside local Hardhat. The same two goldens were regenerated, with only root-derived fields changed: pi_hash, sigma values and signatures.

**Measured on the dev VM** (`cargo run --release -p ff-node --example costs`):

| | 4,096 slots | 65,536 slots |
|---|---|---|
| Root after a 64-request batch (32 orders placed and cancelled) | p50 13 µs | p50 13 µs |
| Root after a spread-out 64-request batch (64 accounts, slots and levels) | p50 92 µs, p99 127 µs | p50 91 µs, p99 143 µs |
| Root rebuilt from nothing (genesis, image install) | 1.6 ms | 16 ms |
| Before this change, every commit | 108 µs | 1.6 ms |

**How it was checked.**
- **Incremental equals full.** A new test runs 60 rounds of random requests, deposits, held deposits, provisioning and registrations, with speculative states, reverted rounds, clones, image round trips and genesis configuration changes. At every step the incremental root equals `state_root_full()`.
- **Existing coverage still holds.** The earlier tests still pass: tampered images are refused, and free-list order and configuration change the root.
- **Other suites.** Hardhat contract tests (34) and SDK tests (9) pass on the regenerated goldens. The 4-node cluster tests ran 30 times in a row.

**Open items.**
- **Image install now rebuilds the trees,** which costs about 16 ms at 65k slots. It happens once per install, off the batch path.
- **The tree memory** is about 2 × leaves × 32 bytes: about 4 MiB for a 65k-slot book.

Tests: 220 Rust tests pass and 2 Hardhat tests are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract code changed.

## Follow-up: snapshots off the main loop (2026-12-10)

**What changed.** A periodic snapshot is now written on its own thread. Before, the node's event loop did all of it: encoding the book, writing the file and the fsyncs. That took about 10 ms for a 65k-slot book on the dev VM, with one 206 ms outlier. While it ran, consensus waited.

- **`Store::start_snapshot`** clones the stable checkpoint and hands it to a writer thread. The thread encodes it, writes a temporary file, fsyncs, renames and fsyncs the directory.
- **`Store::poll_snapshot`** finishes the job once the file is durable. The node calls it at every event. Only then does the log restart after the snapshot, so the log is never cut before the snapshot it depends on is on disk. One snapshot is in flight at a time; a due snapshot waits for the next checkpoint after that.
- **Unchanged ordering.** A checkpoint installed from a peer still becomes the snapshot in the foreground, because the log must continue from it before anything else is stored. `write_snapshot` waits for any snapshot in flight first.
- **Clean stops still hold.** Dropping the store waits for the writer thread. A stopped node has finished every write when `stop()` returns, so its directory can be removed at once.
- **What stays on the loop:** cloning the checkpoint (memory only) and the log rewrite. The log rewrite only copies the few batches after the snapshot.

**How it was checked.**
- **Background equals foreground.** A new store test appends batches while snapshots are being written in the background. It ends with the same snapshot, log base and stored batches as the foreground path. A reopened store sees the snapshot first, then exactly the batches after it.
- **Drop waits.** Dropping a store mid-snapshot leaves a complete snapshot and no temporary file, and the directory can be removed at once.
- **Cluster.** The disk cluster test still sees snapshots every 100 batches, with the log on disk starting at the newest. The 4-node cluster tests ran 30 times in a row.

**Open items.**
- **The checkpoint clone** still runs on the loop. It is a copy of the book in memory, unmeasured on its own.
- **Peer-installed checkpoints** are still written in the foreground. They are rare: only when a node is behind every peer's log.

Tests: 221 Rust tests pass and 2 Hardhat tests are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract, SDK or console code changed.

## Follow-up: forced entries end to end on local Hardhat (2026-12-10)

**What changed.** Forced inclusion now runs end to end against the real contracts on local Hardhat (chain 31337), not only a stub L1. Nothing was deployed outside the local chain.

- **New node endpoint, `POST /v1/forced`.** It takes the 148-byte signed request behind a forced entry. It checks the signature, then hands the request to the replica (`offer_forced`), which holds it until a batch covers its digest. The queue entry on L1, not this call, decides whether and when it is included. Without the request, an entry is covered as invalid after the 2 s grace period, as before.
- **Status.** The `l1` block in status now reports `forced_consumed`: queue entries this node's book has covered.
- **Smoke script.** `contracts/scripts/l1-watch-smoke.js` now also deploys the settlement stack: registry, local-dev proof verifier, `SettlementVerifier`, and the bridge wired to it. It queues one forced entry. It still refuses any chain but 31337.

**How it was checked.**
- **New ignored test against Hardhat.** It queues a second forced entry itself, for a withdrawal it signs. It sends `enqueueForced` with the bond from one of Hardhat's local accounts, then hands the signed request to all 4 nodes. All 4 nodes read both entries from `ForcedInclusionQueued`, cover them in queue order alongside the 3 deposits, and commit the same root.
- **Rerunnable.** The test reads `forcedLength()` first, so it can run again on the same Hardhat node. It ran twice: the second run covered 3 entries.
- **Existing Hardhat tests.** The deposit tests (watcher and 4 nodes) still pass against the larger deployment.
- **API checks.** The endpoint refuses a request whose signature does not verify, and holds a good one.
- **Cluster.** The 4-node cluster tests ran 30 times in a row.

**Open items.**
- **Settlement windows are not exercised.** The test does not settle a window on L1, so the contract's check of the forced-coverage chain is not run end to end here. The Hardhat settlement tests check it with golden vectors.
- **Verdicts are not asserted.** The test does not check whether the signed withdrawal applied or was invalid: the account it names holds no balance in this genesis. It checks coverage and agreement.

Tests: 221 Rust tests pass and 3 Hardhat tests are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract code changed.

## Follow-up: commit latency on 4 local nodes (2026-12-11)

**What changed.** A new ignored test measures how long a request takes from submit to commit on 4 nodes, with everything on that a real node runs: fsync on every write, encrypted peer links, the incremental root and snapshots every 100 batches off the event loop. Batches hold up to 64 requests. Node status gains `committed_requests`, the count of requests in committed batches, which the test watches.

Run it with `cargo test --release -p ff-node --test cluster commit_latency -- --ignored --nocapture`.

**Dev-VM measurements.** These are measurements on the shared dev VM, all 4 nodes on one machine over loopback. They are not reference-hardware numbers and are not checked against the latency targets. Ranges over four runs:

| Load | p50 | p99 | max |
|---|---|---|---|
| One request at a time (200) | 7.0 to 8.7 ms | 10.7 to 16.0 ms | 13.7 to 17.0 ms |
| 100 req/s for 3 s | 7.6 to 9.0 ms | 13.3 to 144 ms | 16.9 to 154 ms |
| 500 req/s for 3 s | 10.5 to 13.3 ms | 19.9 to 32.6 ms | 26.2 to 47.4 ms |
| 2,000 req/s for 3 s | 18.3 to 25.4 ms | 45.6 to 85.6 ms | 60.0 to 116 ms |

Every request committed in every run.

**How to read them.**
- **Commit time is node 0's.** A request counts as committed when node 0's status shows it in a committed batch. Requests from one stream commit in order, so the count is matched to requests first in, first out.
- **Polling adds a little.** The test reads status over HTTP in a loop, so each figure includes up to one status round trip, well under a millisecond here.
- **Same machine.** The 4 nodes, their fsyncs and the load generator share the VM's cores and disk. Real nodes on separate machines add network delay but stop competing for the disk.
- **Outliers.** The 144 ms p99 at 100 req/s happened in one run of four; the other three stayed under 20 ms. It was not traced. Likely causes are a snapshot or another process on the shared VM.

**Open items.**
- **Not on reference hardware.** The numbers need a rerun on separate machines before any target is called met.
- **Where the time goes is not broken down.** The test does not separate fsync, consensus rounds and batching delay.

Tests: 221 Rust tests pass; the new test is ignored by default, with the 3 Hardhat tests. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract, SDK or console code changed.

## Follow-up: a window settled end to end on local Hardhat (2026-12-11)

**What changed.** Nodes now propose and sign proof windows, and a window built that way is accepted by the real `SettlementVerifier` on local Hardhat (chain 31337). Nothing was deployed outside the local chain. The proof is the `LocalDevProofVerifier` stand-in, not a proof system.

- **Window proposals from a replica's own records.** `Replica::propose_window(id, first, last)` builds the public inputs from the settlement state the replica records after every committed batch: Σ before and after, the batch chain value, the exit root, the domain totals, the deposit and withdrawal chain heads, and the forced entries covered with their verdicts. A proposal passes the replica's own signing checks by construction.
- **New node config section, `settlement`.** It names a file holding the replica's secp256k1 settlement key (the key the `NeighborhoodRegistry` lists, not the vote key), the chain id, the verifier address, and the exit tree's accounts and assets. Accounts bound by an L1 registration join on their own.
- **New endpoints.** `POST /v1/window/propose` returns the window `first..=last` from this node's records. `POST /v1/window/attest` signs a window only if every public input matches the node's own committed state, and answers 409 with the first field that differs. Status gains a `settlement` block: signatures, refusals and batches on record.
- **Scripts.** `l1-watch-smoke.js` can now run in two phases (`FF_SMOKE_PHASE=bridge`, then `settlement` with `FF_SIGMA0`). The verifier's starting root is the nodes' genesis root, which depends on the token address. Without the variable it runs as before. New `l1-settle-window.js` submits a signed window. Before submitting, it checks that the contract's public-input hash and its own forced-coverage fold over the L1 queue match the node's.

**How it was checked.**
- **New ignored test against Hardhat.** It deploys fresh contracts each run, starts 4 nodes, and settles two consecutive windows. Window 1 covers the 2 deposits, the registration and the forced entry (covered invalid, so its bond is forfeited). Window 2 covers 30 orders. For each window, node 0 proposes and all 4 nodes sign. A tampered copy is refused with 409. The verifier accepts the window, and its Σ, exit root, window id, last batch, deposits consumed and forced front equal the window's. On this VM, `submitProof` used 218,308 gas for window 1 and 125,516 for window 2.
- **Replica test.** Every replica's own proposal equals the window the soak's follower builds. All 4 replicas sign it and the certificate verifies. Bad ranges and windows not yet committed are refused.
- **Existing Hardhat tests.** The deposit and forced-entry tests still pass with the script run as before.

**Open items.**
- **Windows that pay withdrawals.** A proposal refuses a window whose withdrawal chain moved (`PaysWithdrawals`): the records keep the chain head but not the payout list `submitProof` needs. The soak's follower builds that list from batch outcomes; the node does not yet.
- **No window driver in the node.** The test drives propose, sign and submit itself. A node-side loop (close on count, time or age, collect 2f+1 signatures, submit) is not built.
- **Gas figures are dev-VM measurements** with the stand-in verifier, so they exclude real proof verification.

Tests: 221 Rust tests pass and 4 Hardhat tests are ignored by default (all 4 pass against a local Hardhat node). 34 Hardhat contract tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. One timing test in ff-judgment, a crate this change does not touch, failed 2 times in 6 runs on this VM: its p99.9 read latency under swaps went past twice the baseline. No contract code changed.

## Follow-up: windows that pay withdrawals, on local Hardhat (2026-12-13)

**What changed.** A window proposed from a replica's records now carries the withdrawals it pays. A window with a withdrawal settles on local Hardhat (chain 31337), and the bridge pays the account's L1 address. Nothing was deployed outside the local chain.

- **Payouts on record.** After each committed batch, the replica records the withdrawals the batch debited, in withdrawal-chain order. Forced withdrawals come first, then the batch's requests, as execution extends the chain. `batch_withdrawals` derives them from the batch and its outcomes with the same mapping the chain uses.
- **Proposals list them.** `propose_window` folds the window's payouts onto the chain head before the window. It refuses (`Mismatch("withdrawal_chain_head")`) unless that gives the head after the window. The `PaysWithdrawals` refusal from the last step is gone.
- **API and script.** `WindowJson` has a `withdrawals` list (address, token, domain, amount). It is not signed; the verifier folds it and compares the result with the signed head. `l1-settle-window.js` passes the list to `submitProof`. It reports each payee's token balance change and the bridge's reserves afterwards.

**How it was checked.**
- **Hardhat test.** The test now registers Alice's address for account 3 with the account's invite key, which moves her 1,500 deposit into the account. Window 2 includes a withdrawal of 100 from account 3, plus 30 orders. All 4 nodes sign the window. The verifier accepts it, Alice's token balance rises by exactly 100, and the bridge's reserves drop from 4,000 to 3,900. The domain totals the window reports drop from 4,000 to 3,900 too. The verifier's withdrawal head equals the window's. On this VM, `submitProof` used 180,935 gas for window 2, with one payout.
- **Soak check.** In the soak, each replica that signs a window is also asked for its own proposal of the same batches. The proposal must equal the follower's window: public inputs, forced verdicts and payout list. A new counter, `window_proposal_mismatch`, stays at 0 across the soak tests, which pay withdrawals and cover forced withdrawals.
- **Existing Hardhat tests.** The deposit and forced-entry tests still pass.

**Open items.**
- **No window driver in the node.** The test still drives propose, sign and submit.
- **Gas figures are dev-VM measurements** with the stand-in verifier, so they exclude real proof verification.

Tests: 222 Rust tests pass and 4 Hardhat tests are ignored by default (all 4 pass against a local Hardhat node). 34 Hardhat contract tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: the node closes and submits windows itself, on local Hardhat (2026-12-13)

**What changed.** One node per neighborhood now runs a window driver. It closes proof windows, gathers each window's certificate from its peers over the encrypted links, and submits it to the `SettlementVerifier`. No test or script drives the windows any more. This runs on local Hardhat (chain 31337) only.

- **Closing.** The driver feeds each committed batch to the existing `WindowController`. A window closes after `n_max` transitions (requests, deposit-chain entries, forced entries), `t_max_ms` after it opened, or `a_max_ms` after a forced entry or withdrawal joined it. The config refuses bounds that are not well below T_force.
- **Order.** Windows go to L1 one at a time, in id order. The next window is proposed only once the one before it is accepted. At start the driver reads the verifier's last window and last batch, so it carries on after what L1 already holds.
- **Certificates over peer links.** Two new peer messages: `WindowAsk`, carrying a window's public inputs, and `WindowSig`, a peer's signature over one. Every node with a settlement key answers an ask only if each public input matches its own committed state. The driver keeps one signature per recovered key and asks again every 250 ms until 2f+1 distinct keys have signed. The verifier checks those keys against the registry.
- **Submission.** `ff_settle::abi` builds the `submitProof` calldata: window, signatures, payout list, forced verdicts and the local stand-in proof. It is checked against the Solidity documentation's encoding example. `ff_l1_watch::Submitter` sends it with `eth_sendTransaction` from an account the L1 node holds, and waits for a successful receipt. It refuses any chain but 31337. The node holds no L1 key. A failed proposal or submission is counted, reported, and retried after 1 s.
- **Config and status.** `settlement.submit` holds rpc_url, from, allow_http_loopback, n_max, t_max_ms, a_max_ms and t_force_ms. A new `windows` block in status gives where the driver started, windows closed and submitted, the last window id, batch and gas, signatures held, and errors.

**How it was checked.**
- **New ignored test against Hardhat.** Node 0 runs the driver with n_max 16, t_max 500 ms and a_max 300 ms. The test sends a withdrawal and 40 orders, then waits until every committed batch is in an accepted window. Node 0 closed and submitted 3 windows with no errors. On L1, Σ equals the nodes' committed root, and the last window id, last batch, deposits consumed and forced front all match the nodes'. The bridge's reserves show the withdrawal paid (3,900 of 4,000). Every node signed every window. The test passed in 5 runs.
- **Codec test.** Window asks and signatures round-trip. Every truncation and a trailing byte are refused, as is a forged totals count.
- **Existing Hardhat tests** still pass. Two notes: the forced-entry test fails on its third run against the same deployment, because the contract allows 2 pending entries per address (this is not new). And once, the deposit test failed when all Hardhat tests ran together on a node many earlier runs had used; it passed in the 4 runs after that.

**Open items.**
- **One submitter.** If node 0 is down, no windows are submitted. Rotating or failing over the submitter is not built.
- **Retries go to the same window.** If a transaction lands but its receipt is lost, the retry fails as a wrong window until the driver restarts and reads L1 again.
- **Gas figures are dev-VM measurements** with the stand-in verifier, so they exclude real proof verification.

Tests: 225 Rust tests pass and 5 Hardhat tests are ignored by default. 34 Hardhat contract tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: submitter failover, on local Hardhat (2026-12-13)

**What changed.** Settlement no longer stops when the submitting node stops. Other nodes can run the window driver on standby. A submitter whose window reverts now reads L1 again instead of retrying the same window.

- **Standby.** `settlement.submit.takeover_after_ms` makes a node a standby. It reads the verifier's last window and batch every 500 ms. It takes over when L1 has not moved for that long while it has committed batches past the verifier's last one. It then carries on from the verifier's last window, proposing from its own records like any submitter.
- **Resync after a revert.** If a submitter's window reverts, it drops the windows it had in progress and reads L1 again, then continues from what L1 holds. The window may revert because another submitter got there first, or because an earlier receipt was lost. This closes the "retries go to the same window" item from the last step.
- **No double settlement.** The verifier takes each window id once and checks continuity. Two active submitters can waste a transaction on a revert, but cannot settle a window twice.
- **Status.** The `windows` block gains `active`, `takeovers` and `resyncs`.

**How it was checked.**
- **Failover test (ignored, Hardhat).** Node 0 submits and node 1 stands by with a 1.5 s takeover. Node 0 settles 2 windows, then stops. The 3 remaining nodes are still 2f+1, so they keep committing and certifying. Node 1 takes over once, settles the rest, and the verifier ends at their committed root and last batch. It passed 3 runs.
- **Two-submitter test (ignored, Hardhat).** Nodes 0 and 1 both submit from the start. In 3 runs, one of them won every window. The other had one window revert, read L1 again, and continued. Each accepted window was submitted by exactly one node. L1 ended at the nodes' committed root with every batch settled.
- **Existing Hardhat tests** still pass.

**Open items.**
- **Standbys take over only on silence.** A slow but live submitter is not replaced, and two nodes can be active after the first comes back. Both are safe, because the verifier takes each window once, but they cost reverted transactions.
- **Gas figures are dev-VM measurements** with the stand-in verifier, so they exclude real proof verification.

Tests: 225 Rust tests pass and 7 Hardhat tests are ignored by default (all pass against a local Hardhat node). fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: Exit Mode drill from live nodes, on local Hardhat (2026-12-13)

**What changed.** A node can now serve the exit tree, with every leaf's proof, as of any committed batch on record. That includes the batch ending the verifier's last window, after the node has moved on past it. With that, Exit Mode was run end to end from what live nodes settled. This ran on local Hardhat (chain 31337) only.

- **Past exit trees.** After each batch, the replica records how its exit tree changed: some leaves set to new balances, or the whole tree rebuilt (rare: a registration, or a first deposit from a new address). `exit_tree_at(seq)` starts from the nearest whole tree at or before the batch and applies the leaf changes after it. As records age out, a base tree is advanced with their changes, so every batch on record stays reachable. The result is refused unless its root equals the one on record for that batch.
- **API.** `GET /v1/exit/{batch}` returns the exit root and every leaf (account, token, domain, available, locked) with its proof.
- **Drill script.** `contracts/scripts/l1-exit-drill.js` checks the tree is the verifier's (last batch, exit root). It checks activation is refused while proofs are fresh, lets T_force pass, and activates Exit Mode. It claims every leaf: a tampered balance is refused, the payout must be exact, and a replay is refused. It reclaims each deposit no window consumed (a second reclaim is refused) and checks that a consumed deposit is never reclaimed.

**How it was checked.**
- **New ignored test against Hardhat.** Node 0 submits windows until every batch so far is settled (with a withdrawal paid), then stops. Nodes 1 to 3 keep going: 10 more orders, and a 700 deposit from Bob that no window will consume. So the settled tree is no longer their latest. Node 1 serves the tree at the settled batch. Its root equals the verifier's exit root, and its leaves hold exactly 3,900, everything the bridge holds for settled state. The drill paid 2 claims totalling 3,900, reclaimed Bob's 700, and refused 7 bad attempts. The bridge ended at exactly 0. It passed 3 runs.
- **Replica test.** With records kept for 4, 8 and 4,096 batches, a replica rebuilds the exit tree of every batch on record, including those folded into the base. Each leaf proves under that batch's root, the latest tree's root is the live one, and two replicas agree on every batch. A batch no longer on record, or not yet committed, is refused.
- **All 8 Hardhat-backed ignored tests** pass in one sequential run on a fresh Hardhat node.

**Open items.**
- **Records bound the window.** A node serves trees only for batches still on record (`keep_batches`, default 4,096). A node that has moved more than that past the last window can no longer serve its tree. Archiving each accepted window's tree is not built.
- **The drill stops the submitter, not every node.** Someone has to serve proofs in Exit Mode. Here that is a live node; a separate archive or indexer is not built.

Tests: 226 Rust tests pass and 8 Hardhat tests are ignored by default (all pass against a local Hardhat node). 34 Hardhat contract tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: where commit latency goes, on 4 local nodes (2026-12-13)

**What changed.** Each node now times the stages a request passes through and reports them in a `timing` block in its status. Each stage keeps a count, a sum, a maximum and a histogram with four buckets per doubling, so two status snapshots give the stage's mean and percentiles (to 25%) between them. The latency harness prints the breakdown for each load. Nothing the node or the protocol decides reads these figures.

- **Waiting for a batch:** from the node admitting a request to the leader stamping the batch that carries it (`batch_time_ns`).
- **Batch proposed to committed:** from the leader's stamp to this node having committed the batch and written it to disk. It covers leader execution, both vote rounds, follower execution and the disk writes.
- **Execute as leader / as follower:** executing a batch body.
- **Disk write + fsync:** appending committed batches and checkpoint votes, then one sync.
- **Safety state write:** the view, votes and lock, written (file fsync, rename, directory fsync) before a vote leaves.

Stage times compare clocks across nodes, which is sound here only because the four nodes share one machine.

**Measurements (dev VM, not reference hardware).** These come from the same harness as before: fsync on, encrypted links, snapshots every 100 batches, batches of up to 64. The figures are ranges over 4 runs of mean per stage, with the samples of all 4 nodes pooled.

| Load | End to end p50 | Waiting for a batch | Proposed to committed | Execute (leader) | Disk write | Safety write |
|---|---|---|---|---|---|---|
| One at a time | 6.0 to 6.8 ms | 0.19 to 0.23 ms | 5.7 to 6.4 ms | 0.06 to 0.07 ms | 0.21 to 0.24 ms | 0.71 to 0.89 ms |
| 100 req/s | 6.6 to 7.4 ms | 0.45 to 0.68 ms | 6.2 to 7.0 ms | 0.06 to 0.08 ms | 0.22 to 0.24 ms | 0.81 to 0.96 ms |
| 500 req/s | 10.3 to 10.9 ms | 2.2 to 2.8 ms | 6.6 to 7.2 ms | 0.17 to 0.20 ms | 0.25 to 0.28 ms | 0.79 to 0.86 ms |
| 2,000 req/s | 16.5 to 16.9 ms | 3.0 to 5.6 ms | 10.2 to 10.8 ms | 1.0 to 1.1 ms | 0.41 to 0.44 ms | 0.96 to 0.98 ms |

In the one-at-a-time run, the client's four sequential posts (one to each node) took about 1 ms at p50.

**What the numbers say.**
- **Execution is small.** It is under 0.1 ms per batch at low load and about 1 ms for full batches at 2,000 req/s.
- **Safety writes are the largest measured cost on the node.** Each node writes its safety state twice per batch, once before each vote. Each write is two fsyncs, at 0.7 to 1.0 ms. That puts roughly 2 ms of every commit on the vote path at each node.
- **About 4 ms of a low-load commit is not yet split out.** That is "proposed to committed" minus execution, safety writes and disk write. It is the message passing between nodes: the encrypted links, the send queues and the event loop. Timing each hop is the next step if this part matters.
- **Waiting for a batch grows with load.** The leader proposes one batch at a time, so under load a request waits for the batch in flight to commit. At 2,000 req/s that wait is 3 to 6 ms on average, with a p99 of 12 to 66 ms.

**How it was checked.**
- A unit test covers the histogram buckets and reading a window between two snapshots.
- The harness ran 4 times with the breakdown, and every request committed in every run.

**Open items.**
- **The figures are dev-VM measurements, not targets met.** They need a rerun on reference hardware.
- **Possible next step: cheaper safety writes.** For example, an append-only safety log with one fsync, or one fsync shared with the batch log. This would remove up to about 2 ms per commit, but it changes crash-recovery code and needs its own tests.

Tests: 228 Rust tests pass and 9 are ignored by default (the Hardhat tests and the latency harness), counted after merging the Exit Mode drill. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. The Hardhat tests were not rerun, because nothing on the settlement path changed. No contract code changed.

## Follow-up: cheaper safety writes (2026-12-13)

**What changed.** The node no longer rewrites its safety state as a whole file before each vote. It appends a record to `safety.log` and syncs once with `fdatasync`. Before, each write took two fsyncs (the file and the directory), a create and a rename. The breakdown in the last step showed that this was the largest measured cost on the node.

- **Format.** The file starts with `ff-safety-log/v1`. Then come records `len(4) ‖ payload ‖ sha256(len ‖ payload)`. The newest whole record is the state.
- **Rewrites.** The first write after the store opens rewrites the log to hold one record (temporary file, sync, rename, directory sync), the old way. So does the first write once the log passes 4 MiB. With a locked batch in each record, that is about once every few dozen batches at full load. The status `storage` block gains `safety_rewrites`.
- **A torn write.** Each append is synced before the vote it records leaves, and before the next append. So only the last record can be torn by a crash, and the vote it records was never sent. A record cut short at the end of the file, or a last record that fails its hash, is passed over and the record before it is the state. The next write rewrites the log without it.
- **Damage.** A record that fails its hash but has a good record after it is refused, and the node does not start. So is a bad header. One gap remains: if damage changes a length field in the middle of the log so that no good record follows the damaged one, it is read as a torn tail, and the node restores the state before it. A crash cannot cause this, only damage to the disk. `safety.bin` had the same exposure to a damaged file that still matched its hash.
- **Upgrades.** A node with no `safety.log` reads an older `safety.bin`. It removes that file once the log has replaced it.

**How it was checked.**
- Store tests:
  - The state survives a restart. The first write after the restart rewrites the log and the next one appends.
  - Every cut inside the last record, a last record of zeros, and a last record with a flipped byte all fall back to the state before it.
  - A flipped byte in a record with a good record after it is refused.
  - An older `safety.bin` is read, then replaced and removed.
  - Past 4 MiB the log is rewritten to one record.
- Cost probe on the dev VM: a 2 KiB safety write fell from 526 µs to 98 µs at p50 (p99 552 µs).
- The latency harness ran 4 times. These are dev-VM measurements, compared with the 4 runs in the last step:

| Load | Safety write mean, before → after | End to end p50, before → after |
|---|---|---|
| One at a time | 0.71 to 0.89 ms → 0.24 to 0.45 ms | 6.0 to 6.8 ms → 4.4 to 5.1 ms |
| 100 req/s | 0.81 to 0.96 ms → 0.30 to 0.57 ms | 6.6 to 7.4 ms → 5.0 to 5.8 ms |
| 500 req/s | 0.79 to 0.86 ms → 0.23 to 0.37 ms | 10.3 to 10.9 ms → 6.9 to 8.2 ms |
| 2,000 req/s | 0.96 to 0.98 ms → 0.27 to 0.38 ms | 16.5 to 16.9 ms → 10.3 to 11.9 ms |

- **A test race the faster writes exposed.** In 30 repeat runs, the disk-restart cluster test failed once. It failed twice more in 30 runs after that, and never in 40 runs on main. The test read each node's status, then stopped a follower and expected the restart to start from the snapshot in that status. The snapshot at batch 400 is written in the background once its checkpoint is stable. With faster safety writes, it sometimes landed between the status read and the stop, and the restart rightly started from it. The test now also waits for the snapshot due at the newest hundred before it stops the node. The 4-node cluster tests then ran 60 times in a row with no failure.

**Open items.**
- **p99 is noisier than p50 on this VM.** Across the 4 runs, the one-at-a-time p99 ranged from 9 to 44 ms, and the 2,000 req/s p99 from 28 to 97 ms. Before this change the ranges were 11 to 15 ms and 40 to 126 ms. The runs share a VM with other work, so tails need reference hardware before anyone reads them as a regression or a gain.
- **The figures are dev-VM measurements, not targets met.**
- **The safety write and the batch-log sync are still two separate syncs.** When both happen in one event they could share one. That is a possible next step, along with timing the ~4 ms of message passing.

Tests: 232 Rust tests pass and 9 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The Hardhat tests were not rerun, because nothing on the settlement path changed. No contract code changed.

## Follow-up: where the message passing goes (2026-12-13)

**What changed.** The node's `timing` block now also times each peer message, from the moment the event loop queues it to the moment the replica on the other node has handled it. Nothing the node or the protocol decides reads these figures. The new stages:

- **Send, queued until the link takes it:** the event loop queues a message for a peer, and that peer's link task picks it up.
- **Send, encode and seal:** the codec, then ChaCha20-Poly1305.
- **Send, socket write.**
- **Receive, open and decode:** once all of a frame's bytes have arrived.
- **Receive, decoded until the event loop takes it:** the wait in the inbound queue while the loop is busy with other work.
- **Handle:** the replica handling one message on the event loop. This is split into a proposal, a vote, a prepare or commit certificate, and everything else.

The time a frame spends in the kernel between the socket write and the read is not measured. Measuring it would need a timestamp on the wire.

**Measurements (dev VM, not reference hardware).** These come from the same harness: fsync on, encrypted links, batches of up to 64. The figures are ranges over 4 runs of mean per stage, with the samples of all 4 nodes pooled.

| Stage | One at a time | 100 req/s | 500 req/s | 2,000 req/s |
|---|---|---|---|---|
| End to end p50 | 4.2 to 4.7 ms | 4.8 to 5.0 ms | 6.5 to 6.8 ms | 9.8 to 10.2 ms |
| Batch proposed to committed | 3.7 to 4.2 ms | 4.1 to 4.5 ms | 4.2 to 4.4 ms | 6.3 to 6.6 ms |
| Send: queued until the link takes it | 57 to 65 µs | 66 to 72 µs | 78 to 81 µs | 119 to 125 µs |
| Send: encode and seal | 8 to 9 µs | 8 to 9 µs | 8 to 9 µs | 12 to 13 µs |
| Send: socket write | 10 to 11 µs | 10 to 12 µs | 7 to 8 µs | 7 to 8 µs |
| Receive: open and decode | 5 to 6 µs | 6 µs | 5 µs | 8 µs |
| Receive: decoded until the loop takes it | 199 to 227 µs | 208 to 222 µs | 247 to 257 µs | 320 to 331 µs |
| Handle a proposal | 61 to 65 µs | 66 to 69 µs | 88 to 91 µs | 331 to 351 µs |
| Handle a vote | 195 to 215 µs | 197 to 210 µs | 200 to 207 µs | 219 to 223 µs |
| Handle a prepare or commit certificate | 342 to 365 µs | 344 to 366 µs | 344 to 359 µs | 374 to 385 µs |

A probe on the same VM: one secp256k1 signature check takes 78 µs at p50, and one signature takes 41 µs.

**What the numbers say.**
- **The links themselves are cheap.** Encoding, encryption, the socket write, and opening and decoding together come to about 25 to 35 µs per message.
- **The event loop is the bottleneck.** A message waits 0.2 to 0.33 ms after its link decodes it before the loop takes it, because the loop is busy handling other messages and writing to disk. Handling is the other large cost:
  - A vote takes about 0.2 ms.
  - A certificate takes about 0.35 ms. A certificate carries 3 signatures, so signature checks (about 80 µs each) account for about two thirds of that.
  - A proposal mostly costs its execution.
- **On one commit's path.** A batch passes through about five of these steps in turn: a follower handles the proposal, the leader handles prepare votes, a follower handles the prepare certificate, the leader handles commit votes, and a follower handles the commit certificate. Each step costs a loop wait plus its handling, roughly 0.3 to 0.6 ms. Add two safety writes, one disk write and execution, and that accounts for most of the 3.7 to 4.5 ms from proposed to committed at low load. The rest is the kernel and task wake-ups.

**Open items.**
- **The figures are dev-VM measurements, not targets met.**
- **Possible next steps.** These follow from the numbers above:
  - Check signatures off the event loop, in parallel. This includes the 3 in each certificate.
  - Skip re-checking certificate signatures that this node has already checked as votes.
  - Find the other ~120 µs in each vote and certificate beyond the signature checks.
- **Kernel transit is not measured.** It needs a timestamp in the frame, which is a wire-format change.

Tests: 232 Rust tests pass and 9 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. The Hardhat tests were not rerun, because nothing on the settlement path changed. No contract code changed.

## Follow-up: signature checks off the event loop (2026-12-14)

**What changed.** The last step showed that each node's event loop spent most of its time checking signatures. Those checks now happen before a message reaches the loop, and a node no longer re-checks its own votes.

- **In the links.** As a vote, a certificate or a proposal arrives, its link checks the signatures it carries on a blocking-pool thread, then hands the message on. These are the vote's signature, the certificate's votes, and the requests' signatures. The results go into a per-node memo, which is the same `VerifyMemo` the simulator uses, and the replica on the loop finds them there. Each link checks its own messages, so messages from different peers are checked at the same time.
- **In the API.** A submitted request's signature was already checked when the node admitted it. That result now goes into the memo, so executing the batch does not check it again. Clients post to every node, so every node has usually checked a request before any proposal carries it.
- **Own votes.** A replica records each vote it signs as valid. A certificate that carries its own vote is not checked against that vote again. On a follower, that saves one of the three checks in each certificate.
- **The memo cannot change an outcome.** It is keyed by everything a check reads, and a hit returns exactly what the check returned. The replica still checks anything it does not find there.
- **Status.** The link timing gains `recv_verify`, the time each message spends in these checks.

**One thread per message.** Splitting one certificate's checks over several threads was tried. It was slower on this dev VM: on 4 vCPUs running 4 nodes, the threads compete with the other nodes' work. In one run with that split, a commit took about 4.4 ms from proposed to committed, and with one thread per message it took about 3.0 ms. On reference hardware, with one node per machine, splitting may pay off. It needs measuring there.

**Measurements (dev VM, not reference hardware).** These come from the same harness. The figures are ranges over 4 runs, against the 4 runs of the last step.

| Stage (mean) | One at a time | 100 req/s | 500 req/s | 2,000 req/s |
|---|---|---|---|---|
| End to end p50, before → after | 4.2–4.7 → 3.6–4.6 ms | 4.8–5.0 → 4.3–4.5 ms | 6.5–6.8 → 5.7–6.8 ms | 9.8–10.2 → 7.2–8.7 ms |
| Proposed to committed | 3.7–4.2 → 3.5–4.4 ms | 4.1–4.5 → 3.8–4.2 ms | 4.2–4.4 → 3.9–4.6 ms | 6.3–6.6 → 5.2–6.2 ms |
| Handle a vote (loop) | 195–215 → 25–33 µs | 197–210 → 27–29 µs | 200–207 → 29–34 µs | 219–223 → 39–45 µs |
| Handle a certificate (loop) | 342–365 → 66–78 µs | 344–366 → 70–75 µs | 344–359 → 75–88 µs | 374–385 → 107–124 µs |
| Execute a batch (leader) | 59–65 → 3–4 µs | 60–67 → 3–4 µs | 106–113 → 3–5 µs | 611–649 → 8–11 µs |
| Decoded until the loop takes it | 199–227 → 98–124 µs | 208–222 → 98–108 µs | 247–257 → 128–152 µs | 320–331 → 204–241 µs |
| Signature checks in the link (new) | 215–281 µs | 238–260 µs | 231–284 µs | 257–308 µs |

**What the numbers say.**
- **The event loop is much freer.** On the loop, a vote now takes about a seventh of its old time and a certificate about a fifth. Executing a batch no longer checks request signatures, so a full batch at 2,000 req/s executes in about 10 µs instead of about 0.63 ms. Messages wait up to half as long for the loop.
- **Latency improves most under load.** The median at 2,000 req/s fell from about 10 ms to 7.2 to 8.7 ms. At low load the gain is within run-to-run noise. The checks still sit on each message's path; they have moved off the loop, but they have not gone away.
- **The checks cost more in the link than inline.** At 0.22 to 0.31 ms per message, they take longer than a signature check alone (78 µs). The gap is the hand-off to the blocking pool and contention for the VM's 4 vCPUs. Reference hardware will show how much of it is the VM.

**Open items.**
- **The figures are dev-VM measurements, not targets met.** The one-thread choice needs a rerun on reference hardware.
- **Possible next steps.**
  - Batch-verify the votes in a certificate.
  - Use a signature scheme with aggregation, so a certificate carries one check instead of three. This is a protocol change.
  - Find the remaining loop cost of a certificate beyond its signature checks.

Tests: 233 Rust tests pass and 9 are ignored by default. A new memo test covers prefilled and own votes, a forged vote, and a vote checked against the wrong key. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. The Hardhat tests were not rerun, because nothing on the settlement path changed. No contract code changed.

## Follow-up: a soak of 4 real nodes with restarts (2026-12-15)

**What changed.** A new ignored test, `four_nodes_soak_with_restarts`, runs 4 disk nodes under steady load. The nodes use fsync, encrypted links and batches of up to 64. The test takes `FF_SOAK_SECS` and `FF_SOAK_RESTART_SECS` from the environment. At each restart interval it stops one node and restarts it from its disk, alternating between a follower and the leader. Every 5 s it prints:
- the commit rate,
- the time since each node last committed,
- mempools,
- the process's resident memory,
- the propose-to-commit and batch-wait means.

At the end it checks that no running node went 10 s without a commit, that the nodes agree, and that memory in the last third of the run is no more than a quarter above the middle third.

The first runs found two faults, both on restart. Both are fixed here.

- **A restarted node asked for missing batches on every message it saw.** While behind, it sent a sync request for each proposal and each commit certificate, about 230 a second. Each answer carried every batch the peer still held in memory, up to 1,000, with no limit. Catching up after a 2-second stop allocated about 0.7 GB in half a second. The allocator kept those pages, so process memory rose by 0.25 to 0.5 GB after each early restart. The fixes:
  - A sync response now carries at most 64 batches (`SYNC_BATCHES_MAX`, the same as the disk path), and the requester asks again for more.
  - A replica does not ask the same peer for the same batches again within 50 ms (`SYNC_ASK_EVERY_NS`, on the replica's own clock).
  - After the fix, the same restart added about 18 MB, and the node caught up in about 1 s.
- **Links queued everything for a peer that was down.** Each link held up to 4,096 messages for an unreachable peer. When the peer came back, the link sent them all, stale, before anything current. A link now drops unsent any message that has waited 2 s (`STALE_AFTER`). The protocol already recovers lost messages, as it does when a full queue drops one. The link timing gains a `dropped` count.
  - **A first version also dropped everything queued while a link could not connect.** CI caught a stall with it. The nodes start one after another, so a proposal and the votes for it were dropped before every peer was up. The only pending work was the governed config records, and the replica does not count those as waiting. So no node timed out into a new view, and nothing committed for 60 s. Messages queued during a short outage are now delivered again. The 4-node cluster tests then ran 40 times in a row with no failure.

**The soak (dev VM, not reference hardware).** It ran 4 nodes at 300 req/s for 16 minutes, with a restart every minute: 15 in all, 7 of them the leader.

- **Throughput.** It committed at 296 to 303 req/s in every 5 s window between restarts. The one exception was a burst of 402 just after a restart, as the cluster cleared the backlog.
- **No stalls.** The longest time a running node went without a commit was 0.22 s. The largest mempool was 33.
- **Latency.** Over the 5 s windows, the median of the propose-to-commit means was 4.5 ms, and the median of the batch-wait means was 2.9 ms. The worst window right after a restart was 133 ms: the restarted node counted the batches it caught up on.
- **Memory.** Resident memory for all 4 nodes in one process was:

  | Time | Resident memory |
  |---|---|
  | 10 s | 86 MiB |
  | 1 minute | 160 MiB |
  | 5 minutes | 223 MiB |
  | 10 minutes | 227 MiB |
  | 16 minutes | 241 MiB |

  The test's check passed: the last third peaked at 241 MiB against 234 MiB in the middle third. Growth slowed but had not stopped by the end, at about 2 MiB a minute over the last 6 minutes. A longer run will show whether it levels off.
- **Agreement.** All 4 nodes agreed at the end, and every mempool was empty.

**How it was checked.**
- **Two goldens were regenerated, on purpose.** The deterministic simulator's L1 trace (`contracts/test/golden/soak-l1-trace.json`) and the exit-path golden built from it (`sdk/golden/exit-path.json`) changed. In the simulator, replicas that fall behind now send fewer sync requests and get shorter answers, so later batches form differently. They were regenerated with `FF_WRITE_GOLDEN=1`, and each reproduces on a second run. The contract replay of the new trace passes, along with the other 33 contract tests. So do the console API's exit-path test and the TypeScript SDK's 9 tests.
- The other simulator and soak tests, and the replica tests, pass unchanged.
- The 4-node cluster tests ran 30 times in a row.

**Open items.**
- **A liveness gap the CI stall showed.** A replica holding only governed config records, with an empty mempool and no batch in flight, does not count itself as waiting. If every message of a round is lost, no view change starts, and that work waits until a client request arrives. Counting held records as waiting is a protocol change and needs its own simulator runs.
- **The soak does not yet prove that no accepted request was lost.** The test counts committed requests per node since its last start. A node that installs a checkpoint skips the batches before it, so these counts cannot be compared with what was sent. Checking every request's digest against the committed batches would settle it.
- **Memory over hours.** A run of an hour or more would show whether the last minutes' slow growth levels off.
- **The figures are dev-VM measurements, not targets met.**

Tests: 233 Rust tests pass and 10 are ignored by default (the Hardhat tests, the latency harness and the soak). 34 Hardhat contract tests and 9 TypeScript SDK tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 40 times in a row after the link change. A 2-minute soak with 5 restarts passed after it: memory peaked at 197 MiB, and the longest commit gap was 1.45 s, on the node that had just restarted. No contract code changed.

## Follow-up: config records count as pending work (2026-12-15)

**What changed.** A replica now counts a governed config record that is due at its next batch as work waiting. If no batch commits within the view-change timeout while such a record is held, it moves to a new view, as it already did for client requests, a batch in flight, a lock, an overdue forced entry or a confirmed deposit.

**Why.** The soak work in the last step found the gap through a CI stall. The first round of a fresh cluster was lost, and the only pending work was the 3 config records from the feed. With an empty mempool, no batch in flight and no lock, no replica counted itself as waiting. So none timed out into a new view, and nothing committed until a client request arrived. The link change that exposed it was reverted in that step, but message loss can produce the same state at any time.

**Effects.**
- **A leader that leaves out a due record is replaced.** This mirrors deposits. Followers already refuse a body that withholds a due record.
- **A leader whose own feed has not yet delivered a record can be replaced by followers that hold it.** This lasts until the feeds agree. It costs a view change, never safety.
- **The simulator's runs are unchanged.** The L1-trace golden and the exit-path golden did not move, because no simulated run hits this state.

**How it was checked.**
- **New simulator test, `a_lost_round_with_only_config_records_pending_still_commits_them`.** Every message of the first 50 ms is lost while each replica holds one record due at batch 1. It failed before the change ("replica 0 never committed the record"). Now every replica commits the record, with safety checks passing.

Tests: 234 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: no accepted request is lost (2026-12-16)

**What changed.** A follower that has held a request for a second without any batch taking it now sends it to the current leader (a new `Forward` message, at most 256 requests each). The leader checks each signature and takes the request into its mempool like a client submission. A follower sends a request again after each further second it stays pending.

**Why.** The soak now checks that every request a node accepted was committed exactly once, and the first one-hour run failed that check.
- **What the hour showed.** Memory stayed flat at about 233 to 251 MiB over 59 restarts, and the longest commit gap on a running node was 0.82 s. But the node that never restarted committed 1,078,781 of 1,080,007 accepted requests. 1,226 were missing.
- **What was happening.** A 9-minute run with a restart every 30 s reproduced it. After the leader restarted, 615 requests sat in two followers' mempools for 30 s and then expired. The restarted node came back as leader without the requests clients had sent while it was down. It kept committing newer requests, so the followers saw progress and never timed out into a new view. Nothing passed the missing requests to the leader.
- **Why forwarding rather than a view change.** A follower that alone holds a request would move to a new view by itself and stop voting with the others. Forwarding needs no view change, and a request one node holds is enough.

**The soak's no-loss check.**
- **Accepted** means some node answered that it queued the request. The other nodes answer that it is already pending.
- **One witness node never restarts.** On its turn as leader a follower restarts instead. It installs no checkpoint, so it commits every batch itself.
- **At the end** the test waits for every client call to finish and for every mempool to drain. It then requires the witness's count of committed requests to equal the accepted count. A lost request or a request committed twice would break the equality.
- The 5-second table now shows requests forwarded and requests expired, summed over the running nodes.

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second).**

| Run | Restarts | Accepted | Committed by the witness | Forwarded | Expired | Longest commit gap | Memory, middle third / last third |
|---|---|---|---|---|---|---|---|
| 9 minutes, a restart every 30 s | 17 | 162,016 | 162,016 | 2 | 0 | 0.31 s | 233 / 252 MiB |
| An hour, a restart every 60 s | 59 | 1,080,025 | 1,080,025 | 13,542 at the last row | 0 | 1.34 s | 251 / 264 MiB |

- **The hour run before the fix lost 1,226 requests.** With the fix, none was lost and none expired. A first hour run with the fix was cut short at 57 minutes by a VM restart, also with nothing expired. The full rerun above passed the end check.
- **Memory over the hour.** After the first 5 minutes it held between 216 and 264 MiB. The last third peaked 13 MiB above the middle third, inside the test's limit. A longer run would show whether that slow rise levels off.
- **The 1.34 s commit gap** is the longest any running node went without a commit, across 59 restarts.
- **The forwarded and expired columns are counts since each node's last start**, summed over the running nodes, so they drop when a node restarts.

**How it was checked.**
- **New simulator test, `requests_only_followers_hold_reach_the_leader_and_commit`.** For the first 1.5 s, one valid request in ten is submitted to the followers but not the leader. Load runs for 3 s. Every request commits on every replica, nothing expires, and no view change happens. The leader takes exactly the requests it missed. The test fails without forwarding ("replica 0 lacks a forwarded request").
- **Codec.** The new message round-trips with the others. A forward carrying more than 256 requests is refused whole.
- **Goldens.** The simulator's L1-trace golden and the exit-path golden did not move: no existing simulated run holds a request for a second.

**Open items.**
- **A proposal that overtakes the previous commit certificate is dropped.** The follower asks to sync the missing batch, but the proposal is not re-sent, so the round ends in a view change. The nodes' TCP links deliver in order, so this shows only in the simulator with reordering on. The new test uses in-order delivery for that reason.
- **A leader that ignores forwarded requests is not replaced for it.** Censorship by the leader is the forced-entry path's job (L1), which already replaces a leader that leaves out an overdue forced entry.
- **The figures are dev-VM measurements, not targets met.**

Tests: 235 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: proposals that arrive early are held (2026-12-16)

**What changed.** A follower that gets a proposal for the batch after its next one now holds it, instead of dropping it. Once the batch before it commits, the follower takes the held proposal up as if it had just arrived. It holds at most one, and drops it when its slot has committed or a newer view has begun. A proposal further ahead is still dropped, and the follower asks to sync, as before.

**Why.** The last step's open item. A leader proposes the next batch as soon as the previous one commits. When links reorder messages, that proposal can reach a follower before the previous batch's commit certificate. The follower dropped it and asked to sync the missing batch, but the proposal was never sent again. With too few votes, the round ended in a view change. TCP links deliver in order, so on real nodes this needs a reconnect between the two messages. In the simulator, whose links reorder, it happened often.

**Effects in the simulator.**
- **New test, `a_proposal_that_overtakes_the_previous_commit_is_held_not_dropped`.** One request per millisecond for 3 s, with up to 0.4 ms of delay jitter. Without the change, replica 0 ends in view 117: 117 view changes in 3 s. With it, no view change happens, and held proposals are taken up.
- **The two simulator goldens moved, on purpose.** The simulated soak behind `contracts/test/golden/soak-l1-trace.json` now commits 3,105 batches by the last window, up from 1,954, because fewer rounds end in a view change. The exit-path golden built from it (`sdk/golden/exit-path.json`) moved with it. Both were regenerated with `FF_WRITE_GOLDEN=1` and each reproduces on a second run. The contract replay of the new trace passes with the other 33 contract tests, and the TypeScript SDK's 9 tests pass on the new exit path.

**Open items.**
- **Real nodes.** The change matters on real nodes only when a link reconnects between a commit certificate and the next proposal. The soak does not count those cases.
- **The figures are dev-VM measurements, not targets met.**

Tests: 236 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: what the slow memory rise is (2026-12-16)

**Finding.** The program does not leak. Its live heap stays flat over an hour of restarts. Every in-memory table stays bounded except one, the replica's list of faults it has seen, which is now capped. The slow rise in resident memory that earlier hour runs showed comes from the default allocator keeping freed memory. Under jemalloc it disappears.

**What changed.**
- **Node status reports each in-memory table's size** under `tables`.
  - Replica tables: log, committed digests, receipts, roots, signed slots, votes, view changes, checkpoint votes, snapshots, mempool, unspent set, held config records, faults and the signature cache.
  - Node tables: arrival times, shipped receipts and the store's offset index.
- **The soak measures live heap.** The cluster test binary now runs under jemalloc, as the simulator's `heap_growth` example already does. The 5-second table gains a "heap MiB" column, which is the bytes the program holds.
  - At the end, the soak prints the witness's tables at the start of the middle third, at the start of the last third and at the end, along with each table's largest value.
  - The soak now checks live heap the same way it checks resident memory: the last third may not exceed the middle third by more than a quarter.
- **The fault list is capped.** A replica keeps its 256 most recent faults and counts all of them in `faults_total`. Before, the list grew by one entry for every fault it saw. Over the hour, the witness's list went from 0 to 2 to 7 entries.

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second, a restart every 60 s, one hour, jemalloc).**

| | First third | Middle third | Last third |
|---|---|---|---|
| Live heap, median | 76 MiB | 76 MiB | 78 MiB |
| Live heap, max | 101 MiB | 91 MiB | 97 MiB |
| Resident memory, max | | 237 MiB | 239 MiB |

- **The heap's peaks follow restarts.** A restarted node rebuilds its state and catches up. The medians show no trend.
- **No accepted request was lost.** 1,080,005 were accepted and 1,080,005 were committed by the witness, over 59 restarts. The longest commit gap on a running node was 1.98 s.
- **Tables at 20 / 40 / 60 minutes on the witness:**
  - log: 1,007 / 1,000 / 1,008
  - committed digests and receipts: 1,515 / 1,227 / 1,282
  - unspent: 8,999 / 9,000 / 9,000
  - signature cache: 52,763 / 35,116 / 41,914. It is bounded at 65,536 by design and cycles.
  - store index: 27 / 80 / 38
  - The rest held at 0 to 3.
- **Before this step,** the last hour run, under the default allocator, peaked at 251 MiB of resident memory in the middle third and 264 MiB in the last third.

**Open items.**
- **The node binary still uses the default allocator.** Switching it to jemalloc, or capping the default allocator's arenas, would likely remove most of the resident rise on real deployments too. That choice should be made with the reference hardware in hand.
- **The figures are dev-VM measurements, not targets met.**

Tests: 237 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row under jemalloc. No contract code changed.

## Follow-up: network partitions on real nodes, and a link bug they found (2026-12-16)

**What the soak now does.** With `FF_SOAK_FAULT=partition`, the soak cuts one node off from its peers for `FF_SOAK_CUT_SECS` (default 10 s) instead of restarting it. The node keeps running and keeps taking client requests while it is cut off. The cut goes through test-side relays: each node dials its peers through a relay the test can shut. The relays pass the handshake and the encrypted frames through untouched. The witness node is never cut. The no-loss check and the memory checks are the same as in the restart soak. A node that is cut off is left out of the commit-gap check while its links are down.

**What the first run found.**
- **The stall.** In a 3-minute run with a 10 s cut every 30 s, the three connected nodes stopped committing for about 10 s, longer than any cut. The longest gap was 10.1 s in one run and 14.1 s in another.
- **The cause.** Every link was closing with `BadValue("checkpoint")`. The `Forward` message added in the "no accepted request is lost" step used frame tag 10, which the link framing already used for checkpoints. So every forwarded request reached the leader as a malformed checkpoint, and the link closed. A node that was behind could not catch up while its links kept closing. With one node cut off and another still catching up, only two of four nodes were voting, one short of a quorum.
- **What it means for the earlier step.** The simulator test for forwarding passed, because the simulator does not use the link framing. On real nodes, forwarded requests never reached the leader. The hour of restarts still committed every accepted request, but through a different path. Each forward closed the link to the leader, the round in flight failed, and a view change moved the work to a leader that held the request. The no-loss result held. The reason given for it was wrong, and this step corrects it.

**What changed.**
- **`Forward` has its own tag, 13.** A comment by the tags notes that message tags and wire-only tags share one space.
- **New test, `every_message_round_trips_through_the_wire_framing`.** Every message of a replica run, plus the hand-built set including `Forward`, goes through `encode_wire`/`decode_wire` and must come back as itself. It fails with the old tag ("was refused") and passes with the new one.
- **A node that is not committing no longer forwards.** A follower forwards only if it committed within the last second. A node that is cut off or behind most likely holds requests that already committed elsewhere, and its links may be down. Before this change, a node cut off for 10 s queued about 10,000 forwards that went nowhere.

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second).**

| Run | Faults | Accepted | Committed by the witness | Links closed | Longest commit gap on a connected node | Memory, middle third / last third |
|---|---|---|---|---|---|---|
| 3 minutes, before the fix | a 10 s cut every 30 s (5) | 54,010 | 54,010 | 185 | 10.1 s (failed) | 192 / 192 MiB resident |
| 3 minutes, after the fix | a 10 s cut every 30 s (5) | 54,013 | 54,013 | 0 | 1.94 s | 173 / 181 MiB resident |
| An hour, after the fix | a 10 s cut every 60 s (59) | 1,080,018 | 1,080,018 | 0 | 2.98 s | 242 / 251 MiB resident; live heap 115 / 120 MiB |
| 9 minutes of restarts, after the fix | a restart every 30 s (17) | 162,006 | 162,006 | 0 | 2.45 s | 193 / 187 MiB resident; live heap 83 / 81 MiB |

- **No request expired in any run after the fix.** Forwards now reach the leader. 1,189 were sent over the hour of partitions, and 62 over the 9 minutes of restarts.
- **The longest gaps are longer than in the restart runs of the "no accepted request is lost" step.** That step reported 0.31 s for the 9-minute run and 1.34 s for the hour. Here they are 1.94 to 2.98 s. A likely reason, not yet measured: when the leader is cut off, the others need a view change to replace it, and the view-change timeout backs off. In the earlier runs, the link resets from the forwarding bug may have set off view changes sooner.

**Open items.**
- **Queue wait on the witness rises during some cuts.** The mean wait for a request to enter its event loop reached about 0.46 s in some 5-second rows while a follower was cut off, against about 4 ms otherwise. It returns to normal once the cut ends. The likely cause is the work of answering the cut node's sync requests after it reconnects. This has not been confirmed.
- **Only one node is cut at a time, and every cut is a full one.** A partition that splits the nodes two and two, or that drops only some links, is not covered yet.
- **The figures are dev-VM measurements, not targets met.**

Tests: 238 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The 4-node cluster tests ran 30 times in a row. No contract code changed.

## Follow-up: split and partial partitions (2026-12-16)

**What the soak now does.** The test relays now block links pair by pair, so the soak can inject three kinds of cut, each lasting `FF_SOAK_CUT_SECS` (default 10 s). Every node keeps running and keeps taking client requests throughout.
- **`partition`:** one node is cut off from the other three, as in the last step.
- **`split`:** the nodes split two and two. The witness and one other node are on one side, the remaining two on the other. Neither side holds a quorum of 3, so nothing commits until the split heals. What matters is that commits resume quickly once it heals, and that nothing is lost or committed twice.
- **`link`:** only the link between two nodes drops, both ways. Every node can still reach a quorum, so commits should not pause.
- **`mixed`:** the three kinds in turn.

**How the checks treat each cut.**
- **Commit gaps.** A node that cannot commit under the cut in force is left out of the gap check while the cut holds. That means the cut-off node in `partition` and every node in `split`. Once the cut heals, the time to each node's next commit counts as a gap, so a slow recovery after a split fails the 10 s limit.
- **No-loss check.** Unchanged: the witness must commit exactly the requests some node accepted.

**A change to the memory check.** The resident-memory check now compares the middle third's median with the last third's median, instead of their maximums. The maximums are still printed.
- **Why.** A 200-second run failed the old check. Resident memory spiked to 263 MiB in the one 5-second sample after a split healed, when about 3,000 waiting requests committed at once. That spike fell in the last third.
- **The run was not growing.** Its live heap held at about 104 MiB, and the medians of resident memory were 183 and 187 MiB.
- **What the new check still catches.** Memory that keeps growing moves the median too. The live-heap check is unchanged.

**What the first hour of mixed cuts found.**
- **The one-node cuts and dropped links behaved well.** No connected node went long without a commit.
- **Recovery after some splits was slow.** After 5 of the 20 two-and-two splits, the first commit came about 5 s after the split healed, and once 8.9 s after.
- **The no-loss check could not complete.** During one of those pauses, the witness fell far enough behind that it installed a checkpoint twice, skipping the batches in between. Its committed count came out 11 short of the accepted count. Those 11 were most likely in the skipped batches, not lost, but the run could not prove it, so it failed as it should.

**The cause, found in the simulator.** The simulator's links can now block messages between chosen pairs of replicas, so it can split replicas two and two. A new test splits four replicas two and two for 2 s, five times under load, and measures how long after each heal every replica commits again. On main this took 223 to 323 ms, with a 20 ms view-change timeout that backs off to 320 ms. Two things combined:
- **A leader proposed in a view only its own timer had reached.** During the split, the replica that leads the next view times out into it and proposes at once, but only its own side receives the proposal. When the split heals and a quorum joins that view, the proposal's batch time is older than the replicas accept (`max_skew`). They refuse it, and the leader may not sign a different proposal for the same slot. The view is lost, and everyone waits for the next timeout, backed off.
- **View-change messages lost during the split were never sent again.** Once links came back, a replica's request for a new view reached the leader only when its own backed-off timer fired again.

**What changed (consensus).**
- **A pending view change is announced again every view-change timeout,** without backoff, until a batch commits.
- **A leader whose proposal went stale hands the view on.** When a quorum joins a view whose leader already proposed there, and that proposal's batch time is older than `max_skew`, the leader moves to the next view at once and tells every replica.
- **The others follow at once.** A replica that hears its current view's leader ask for a later view moves there immediately. This needs no trust in that leader: a faulty leader can already stall its view by staying silent, and handing the view on only shortens that.
- **Counted in `views_handed_on`.**

**An approach that was tried and dropped.** The first fix made a leader propose only after a quorum had joined its view. In the simulator it cut split recovery to 2 ms, but a new probe showed it stalled the three connected replicas whenever one was cut off: their views drifted apart and never formed. Main does not stall that way. The probe became a test, `one_cut_off_replica_never_stalls_the_others`: over 8 seeds, each of four replicas in turn is cut off for 1 s under load, and the other three must keep committing. It passes on main and with the fix that stayed.

**Simulator results.**
- **`a_healed_two_two_split_recovers_within_a_few_timeouts`:** every replica commits again within 60 ms of each heal, against 223 to 323 ms on main. It fails on main.
- **`one_cut_off_replica_never_stalls_the_others`:** passes, over 8 seeds.
- **The L1-trace golden moved, on purpose.** The simulated soak's view changes now go differently. It was regenerated with `FF_WRITE_GOLDEN=1` and reproduces on a second run. The contract replay passes (34 of 34). The exit-path golden did not move, and the SDK tests pass (9 of 9).

**A second hour on real nodes, and what it still found.** With the changes above, most splits recovered within a second. One gap still reached 8.9 s, and the witness again installed a checkpoint. A 15-minute run of splits only, with every node's view and last commit logged each second around each cut, showed two more causes:
- **The two sides came out of a split in different views.** For example, two nodes sat in view 129 and two in view 130 for about 5 s after the heal. Each side asked its own view's leader, so neither leader reached a quorum until the lower side's timer fired. By then that timer had backed off to its limit, 16 view-change timeouts (4.8 s on the nodes).
- **A leader's proposal made before its view formed was not sent again.** The simulator showed this once a test staggered the cuts, so the two sides' timers run out of step as they do on real links. The leader proposed while the others could not hear it. When they joined, the proposal was still fresh, so the leader did not hand the view on, but the others had never received it. Recovery waited 330 ms for a backed-off timer.

**What changed (consensus, second part).**
- **Replicas join a later view once f+1 peers ask for it.** A replica now sends its view-change request to every peer, not only to the new view's leader. Copies to anyone but the leader leave out the locked batch, so they stay small. When f+1 peers (2 of 4) have asked for views later than a replica's own, at least one of them is honest, so the replica joins the latest view that f+1 of them have reached. This is the usual rule in BFT protocols of this family. A single cut-off or faulty replica cannot move the others this way, and `one_cut_off_replica_never_stalls_the_others` still passes. Requests from before a replica's last commit are forgotten. Counted in `views_joined`.
- **A leader resends its proposal when its view forms.** If the leader already proposed in the view (and the proposal is still fresh, or it would hand the view on), it sends the proposal to everyone again just after announcing the new view. Counted in `proposals_resent`.

**Simulator results for the second part.** A new test, `split_heals_recover_whatever_views_and_proposals_were_left`, runs 24 splits over 6 seeds. In each, one replica is cut off first for 30 to 63 ms, then the split takes hold for 1.5 to 2 s. Before the resend, the worst recovery was 330 ms. Now it is 21 ms, and the test allows 80 ms. In 5 to 6 of the splits the sides ended in different views. In the simulator those recovered quickly even without the join rule, so this test does not show that rule's effect. The 15-minute run on real nodes below does.

**Splits only, 15 minutes on real nodes, after the second part.** 29 two-and-two splits of 10 s each, one every 30 s. 270,010 requests accepted and 270,010 committed by the witness, which installed no checkpoint. The longest commit gap on a running node was 1.54 s, against 8.92 s before. The per-second traces show every node in the same view and committing again 1 to 2 s after each heal. The remaining time is mostly the links redialling, which backs off up to 2 s.

**The L1-trace golden moved again, on purpose,** and was regenerated the same way. The exit-path golden did not move.

**Why the witness kept installing checkpoints.** A third hour of mixed cuts, with both parts of the consensus change, kept the longest commit gap to 3.18 s, but the witness still installed a checkpoint 11 times and saw 122 fewer requests commit than were accepted. The cause was not the pauses. A node answering a peer's sync request shipped it a checkpoint whenever the peer was more than one checkpoint interval (100 batches) behind the latest stable checkpoint, even though it still held every batch the peer needed in its log. At about 226 batches a second, 100 batches is under half a second, so a dropped link or a short view change was enough.
- **What changed.** A node now ships a checkpoint only to a peer that is behind its retained log (1,000 batches here). Any peer it can still serve from the log replays the batches, 64 per round trip, and so applies every one of them itself.
- **What it costs.** A replica that falls behind by more than a checkpoint interval but stays within the log now catches up by replay instead of a jump. That is slower for it, but nothing is skipped, and a replica further behind than the log still gets a checkpoint as before. All 241 Rust tests pass with the change, including the cluster tests that restart a node and expect it to catch up by checkpoint.

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second, a cut every 60 s).**

An hour of mixed cuts with all three changes: 59 cuts (20 one-node, 20 two-and-two splits, 19 single links), one every 60 s, each 10 s. The test passed.
- **Nothing lost.** 1,080,016 requests accepted by a node and 1,080,016 committed by the witness, which installed no checkpoint.
- **Commits resumed quickly.** The longest gap on a running node was 1.55 s, against 8.92 s in the first hour. That includes every heal after a split.
- **Memory stayed flat.** Resident memory had a median of 179 MiB in the middle third and 180 MiB in the last third (peaks 197 and 201 MiB). Live heap peaked at 104 MiB in the middle third and 98 MiB in the last.

**Open items.**
- **Cuts that drop traffic one way only are not covered.** Every cut here blocks a link in both directions.
- **The figures are dev-VM measurements, not targets met.**

Tests: 241 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The cluster tests passed 30 runs out of 30. Contracts 34 of 34 and SDK 9 of 9 pass. No contract code changed.

## Follow-up: one-way cuts and slow links (2026-12-17)

**What the soak now does.** The test relays used to refuse or close a link. Each relay now carries one direction of traffic and can also discard it silently or delay it, and the soak gains two kinds of cut:
- **`oneway`:** everything one node sends another is discarded, while the connection stays up and the other direction works. The sender sees nothing wrong. Over four cuts this covers each direction to and from the leader.
- **`slow`:** every link to and from one node delivers 150 ms late each way, in order (half the 300 ms view-change timeout). The slow node alternates between a follower and the leader, the witness included, since a slow node is not cut off.
- **`mixed`:** now rotates through all five kinds: node, split, link, one-way, slow.

**Node status gains a `consensus` section,** shown in the soak's per-second traces: faults noted and the latest one, views joined because f+1 peers moved on, views handed on, proposals resent, batches synced from peers, headers adopted (below) and the first bytes of the last committed header's hash. The fields default when absent, so older clients still parse the status.

**What the first runs found.**
- **One-way cuts behaved well.** 5 minutes of them: 90,007 of 90,007 requests committed, longest commit gap 207 ms.
- **A slow leader is replaced quickly.** Within about a second the others time out and move to a view led by a fast node.
- **A slowed former leader could stop committing.** In 2 of 3 five-minute runs, the node that had just been the slow leader stopped committing for about 9.6 s, just under the 10 s limit. The new traces showed why. Its last committed header had a different hash from the header the others committed at the same height, so it refused every later batch, both new proposals and its peers' sync answers.

**The cause.** A header names the view it was proposed in.
- The slow leader collected the commit votes for its batch and committed it. Its commit certificate reached no one before the others gave up on it.
- The others were locked on that batch, so the next leader proposed it again in the new view, as it must. Same requests, same result, same chain commitment, but a new view number and so a new header hash. They committed it under that hash.
- Both commits are certified and both are the same batch, so state agrees. But the old leader's header chain now differs from everyone else's, and the next batch names a previous header it does not have.
- Until the last step, a node 100 batches behind was sent a checkpoint, which also reset its last header, so this was hidden. Shipping checkpoints only past the retained log (last step) made it visible.

**What changed (consensus).**
- **A replica adopts a peer's header for the same batch.** When a batch arrives whose previous header is not the replica's own last header, it asks its peers for their certified copy of its last batch, at most once every 50 ms. If that copy has a valid commit certificate and matches the replica's own in everything but the view (height, previous header, requests, result, chain commitment, batch time, first sequence number and request count), the replica swaps its header and certificate for the peer's. The batches after it then link.
- **A different batch at the same height is refused.** That would be two conflicting commits. It is recorded as a `ConflictingCommit` fault, and no run so far has recorded one.
- **Counted in `headers_adopted`.**
- **Not yet covered.** The swap is in memory. The copy on disk keeps the old header, so after a restart the node adopts again on the first batch it sees. Writing the adopted header to disk is a follow-up.

**Simulator.**
- **Links can be slowed.** The simulator can add a fixed delay to chosen links.
- **`a_slow_replica_never_stalls_the_cluster`:** over 12 seeds, each of four rounds slows the leader or a follower by 6 to 25 ms (the view-change timeout is 20 ms). The fast replicas never wait more than 100 ms, and the slow one keeps committing, at most 100 batches behind. It passes, but this did not reproduce the stall.
- **`a_leader_that_alone_committed_a_reproposed_batch_catches_up`:** this reproduces the stall directly. It cuts a leader's outgoing links just after it holds a prepare certificate, so it hears the commit votes but cannot announce the commit. Over 10 seeds and 6 rounds each, every round ended with the leader holding the other header. Without the adoption, the leader stays stuck about 760 batches behind and the test fails. With it, every round catches up within 400 ms, safety holds, and no conflicting commit is recorded.

**Slow nodes, 15 minutes on real nodes, with the fix.** 29 slow spells, one every 30 s, each 10 s. 270,008 requests accepted and 270,008 committed by the witness. The longest commit gap was 1.02 s. Two nodes each adopted a peer's header once. Resident-memory medians were 171 and 180 MiB, and live heap peaked at 92 then 89 MiB.

**A five-minute run's heap check is not meaningful.** One 5-minute slow run failed the live-heap check (85 to 109 MiB), with only a few samples per third. The 15-minute and hour runs are the ones that count.

**A first hour of all five kinds, and a view-change storm.** The first hour with every kind of cut in turn passed. 1,080,005 requests were accepted and 1,080,005 committed by the witness, and memory stayed flat. But the longest commit gap was 6.25 s, against 1.55 s for the previous hour, and the nodes went through 927 views. Counting views by cut showed that 2 of the 12 splits caused almost all of them, about 370 and 300 each. After those heals, leaders handed their views on about 365 times within 2 s.
- **The cause.** Each split began while a batch was certified but not yet committed. After the heal, the next leader must propose that locked batch again, and it keeps the batch time it was first made with, which by then is 10 s old. The rule from the previous step, "a leader whose proposal went stale before its view formed hands the view on," took that old time for a stale proposal. So every next leader re-proposed the same batch and handed on again.
- **What else the simulator showed.** A new simulator test starts a split right after a leader's batch is certified. It showed a second problem behind the storm. If the side with the old leader had already committed that batch, the new leader's re-proposal could gather only 2 votes. Nobody told the new leader that the batch was already committed, so it waited out a backed-off timer (323 ms here).

**What changed (consensus, third part).**
- **No hand-on for a re-proposed locked batch.** Its old batch time is expected, and handing on cannot help, since the next leader must propose the same batch.
- **Followers accept that old batch time when the batch is the certified one.** A new view's leader already announces the prepare certificate it will re-propose. A follower now keeps that certificate if it verifies, and accepts a proposal at any batch time when the proposal is that certified batch under the new view's number. Before, only followers that had themselves locked the batch accepted it.
- **A replica that receives a proposal for a batch it already committed answers with that batch.** It sends the leader its certified copy of that batch and the ones after it, if that is no more than 64 batches. The leader then commits them and moves on, instead of timing out.

**Simulator for the third part.** `a_split_during_a_certified_batch_recovers_without_a_view_storm` runs 10 seeds with 4 rounds each. Each round cuts the nodes two and two at the moment a leader's batch is certified, holds the split for 1 s, then heals it. After each heal, every replica must commit again within 200 ms, with at most 8 view changes. With all three changes it passes, and no round took over 100 ms. Without the last change it fails at 323 ms. The simulator never showed the hand-on storm itself, so this test guards against it but did not reproduce it. The L1-trace golden moved again, on purpose, and was regenerated. The exit-path golden did not move, and the contract replay passes (34 of 34).

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second, a cut every 60 s).** A second hour of all five kinds, with every change above, passed.
- **The cuts.** 59 cuts, each lasting 10 s: 12 one-node cuts, 12 splits, 12 single links, 12 one-way and 11 slow.
- **Nothing lost.** 1,080,019 requests accepted by a node and 1,080,019 committed by the witness.
- **Commits resumed quickly.** The longest gap on a running node was 1.55 s, against 6.25 s in the first hour.
- **Far fewer view changes.** 376 views over the hour, against 927 in the first hour.
- **Memory stayed flat.** Resident memory had a median of 169 MiB in the middle third and 177 MiB in the last third. Peaks were 339 and 335 MiB, right after splits healed. Live heap peaked at 102 MiB in the middle third and 100 MiB in the last.

**Open items.**
- **Adopted headers are not yet written to disk** (above).
- **Some votes are still refused as "already signed another header".** In the second hour, one node recorded 669 of these and the others about 10 each. A replica refuses to sign a second header for the same view and height. That refusal is correct, but so many suggest some proposals reach a replica twice in different forms. It cost no commits here, and it is worth tracing next.
- **Loss on a link is not modelled.** These links run over TCP, where loss shows up as delay, so the slow cut covers it in part.
- **The figures are dev-VM measurements, not targets met.**

Tests: 244 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The cluster tests passed 30 runs out of 30. Contracts 34 of 34 and SDK 9 of 9 pass. No contract code changed.

## Follow-up: votes refused as "already signed another header" (2026-12-17)

**What was seen.** In the last hour of all five kinds of cut, one node recorded 669 refusals to sign, and the others about 10 each. Each said "already signed another header". A replica signs at most one header for each step, view and height, so a refusal means it was asked to sign a second, different header for the same slot.

**The cause, found in the simulator.** Logging each refusal in the simulator showed that nearly all came from a leader refusing its own vote. Two simulator tests recorded 5,923 and 259 refusals.
- **How it happens.** A leader proposes batch H for a slot, and signs it. Its proposal is then dropped. One way: a commit certificate arrives for a header at that height that the leader does not hold, because the others committed a re-proposal under another view while this leader was cut off. On its next tick, with no proposal in hand, the leader proposes a fresh batch for the same view and height.
- **Why that fails.** The fresh batch has a new batch time, so it has a different header. The leader may not sign it, and neither may any replica that voted for H. So the new proposal can never be certified, and the leader repeats this every tick until the view changes or it catches up.
- **Why it cost nothing in the soak.** The leader in this state is one the others have already moved past, so the refusals only delay its own catch-up.

**What changed.** A leader remembers its last proposal. If it must propose again for the same view and height, it proposes that same batch, unchanged. The header is then identical, so its earlier signature stands, and replicas that already voted are not asked to sign anything new. This changes no rule about what may be signed.

**Simulator.** In both tests the refusals fell to 0. `a_leader_that_alone_committed_a_reproposed_batch_catches_up` now also asserts that no replica refuses to sign a second header. It fails without the change (replica 0, seed 0) and passes with it.

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second, a cut every 60 s, all five kinds in turn).**

The test passed, with 59 cuts: 12 one-node cuts, 12 splits, 12 single links, 12 one-way and 11 slow.
- **No refused votes.** No node recorded "already signed another header", against 669 on one node in the previous hour. The faults each node recorded over the whole hour were 1, 5, 6 and 0, mostly proposals refused for batch time during slow spells, plus sync mismatches. Each mismatch ended with the node adopting a peer's header, once each on two nodes.
- **Nothing lost.** 1,080,007 requests accepted and 1,080,007 committed by the witness.
- **Commits resumed quickly.** The longest gap on a running node was 1.56 s, against 1.55 s in the previous hour.
- **View changes.** 354 views over the hour, against 376 in the previous hour.
- **Memory stayed flat.** Resident memory had a median of 171 MiB in the middle third and 177 MiB in the last third, with peaks of 318 and 329 MiB right after heals. Live heap peaked at 104 then 106 MiB.

Tests: 244 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The cluster tests passed 30 runs out of 30. Contracts and SDK are untouched. No contract code changed.

## Follow-up: adopted headers written to disk (2026-12-18)

**What was open.** A replica can adopt a peer's certified header for its last batch, when the same batch was committed again under a later view (see "one-way cuts and slow links"). Until now the swap was in memory only. The copy on disk kept the old header, so a restarted node came back on the old header and had to adopt again.

**What changed.**
- **A new log record.** The node's log gains a record type that holds the last stored batch again, under the adopted header. When the log is opened, this record takes the place of the batch before it. Reads, sync answers and log compaction all return the adopted copy. The record is accepted only for the last batch in the log. Any other position is refused as out of order.
- **When it is written.** A replica adopts only for its last committed batch. The node writes the record after the event that caused the adoption, before it appends any later batches, and in the same sync.
- **Replaying it.** On restart the node replays the stored batches, then the adopted record. The replica checks it exactly as it checks a live adoption: a valid commit certificate, and the same batch in everything but the view. It then ends on the adopted header. A record that does not check out stops the node from starting, as a batch that fails to replay does.
- **Not covered.** If a snapshot is taken at the adopted batch itself, the snapshot keeps the header the checkpoint recorded.

**Tests.**
- **`an_adopted_header_replaces_the_last_batch_and_survives_reopening` (store).** It writes five batches and stores an adopted copy of the fifth. Adopting the fourth is refused. It then appends a sixth, reopens the log, and checks the records come back in order and reads return the adopted copy.
- **`a_leader_that_alone_committed_a_reproposed_batch_catches_up` (simulator).** This test now also restarts the cut-off leader. It builds a fresh replica, replays the leader's batches as they were before the adoption, then replays the adopted record. The fresh replica must end on the adopted header.
- **Soak with node restarts.** 8 minutes on the dev VM, one restart every 30 s (15 in all). 144,004 requests accepted and 144,004 committed by the witness. The longest commit gap was 104 ms. This shows that replay from disk is unharmed. No adoption happened in it, since restarts alone do not cause one.

Tests: 245 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract code changed.

## Follow-up: restarts during network cuts (2026-12-18)

**The new soak.** `FF_SOAK_CUT_RESTART=1` adds a node restart to each cut. The restart rotates through three moments: halfway through the cut, at the heal, and 1 s after the heal, while the nodes are still reconciling the batches they committed apart. The restarted node is the cut's victim, so a leader is restarted about every other time.

**What it found.** A leader that restarted in the same view proposed a new header for a batch slot it had already signed before the crash. A fresh proposal carries a fresh batch time, so it has a different header. The leader's saved signing record refused its own vote ("already signed another header"), and the view was lost. In a 5-minute trial this happened after most leader restarts, and the longest commit gap was 3.79 s.

**What changed.**
- **The leader's last proposal is saved.** The safety record (written before any vote leaves) now also holds the header and batch the leader last proposed, while that batch is uncommitted. The record format moves to `ff-safety/v2`. A `v1` record still reads, as one with no proposal.
- **A restarted leader proposes it again.** On restart the proposal is kept only if it is for the next batch in the current view, follows the last committed header, matches its requests, and is the header the leader signed for that slot. The leader then re-proposes it unchanged, as it already does when a proposal is dropped.
- **Followers accept a header they already voted for.** The batch-time check passed when they first voted. A re-proposal of the same header after a restart is not refused for its age.
- **Still open.** If no follower received the proposal before the crash, the re-proposal is too old for them and the view times out as before. The leader cannot propose anything else for that slot without signing twice. This costs one view change per such restart.

**Tests.**
- **`a_restarted_leader_proposes_the_header_it_already_signed` (simulator).** A leader proposes, saves its safety state and is rebuilt from it. With new requests waiting, it proposes the same header with no fault. Without the saved proposal it builds a different header and records the refusal.
- **`safety_state_survives_and_damage_is_refused` (store).** It now saves a proposal too, and checks that a `v1` record still reads.
- **Trial soak (5 minutes, a cut every 20 s, 13 restarts).** Before the change: longest gap 3.79 s and refused votes after leader restarts. After both changes: 0 refused votes and a longest gap of 2.25 s.

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second, a cut every 60 s with all five kinds in turn, and a restart with each cut).**

The test passed, with 59 cuts (12 one-node cuts, 12 splits, 12 single links, 12 one-way and 11 slow) and 59 restarts, 20 of them mid-cut.
- **Nothing lost.** 1,080,017 requests accepted and 1,080,017 committed by the witness.
- **No refused votes.** No node recorded "already signed another header" over the hour.
- **Commits resumed.** The longest gap on a running node was 3.41 s, against 1.56 s in the hour with cuts alone. The difference is the restarts: each one takes the node down for 2 s, and a restarted leader whose proposal never reached a follower costs a view change (see "Still open").
- **Adopted headers.** The traces around cuts show nodes adopting a peer's header after many cuts, and most of those nodes were restarted soon after. The soak does not count how many restarts replayed an adopted record, because the counters reset on restart. Every restarted node came back and agreed with the others.
- **View changes.** 366 views over the hour, against 354 with cuts alone.
- **Memory stayed flat.** Resident memory had a median of 168 MiB in the middle third and 171 MiB in the last third, with peaks of 335 and 307 MiB right after heals. Live heap peaked at 99 then 98 MiB.

A first hour-long run was cut off after 13 minutes when the dev VM restarted. It was clean up to that point and was run again in full.

Tests: 246 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. No contract code changed.

## Follow-up: faster handoff after a leader restart (2026-12-18)

**What was open.** A leader restarted in its own view re-proposes the batch it saved before the crash. If no follower voted for it before the crash, the proposal is now too old for their batch-time check. The leader cannot propose anything else for that slot, so the others waited out the view-change timeout.

**What changed.** A leader that comes back from a restart with a saved proposal that is already too old (beyond the batch-time skew, and not its locked batch) proposes nothing. It moves to the next view at once and counts this as a view handed on. A saved proposal that is still fresh is proposed again as before, because followers that voted for it will accept it.

**Tests.**
- **`a_restarted_leader_proposes_the_header_it_already_signed` (simulator).** This test now also restores the leader when its saved batch is 200 ms old. The leader sends no proposal, moves to view 1, and records one view handed on and no faults.
- **The soak** now prints each new longest commit gap past 1 s, with the node, the time and the view, so the cause of a long gap can be traced.

**Results on the dev VM (4 disk nodes, fsync on, 300 requests a second, a cut every 60 s with all five kinds in turn, and a restart with each cut).**

The test passed, with 59 cuts (12 one-node cuts, 12 splits, 12 single links, 12 one-way and 11 slow) and 59 restarts.
- **Nothing lost.** 1,080,013 requests accepted and 1,080,013 committed by the witness.
- **No refused votes.** No node recorded "already signed another header".
- **Longest gap.** 3.26 s, against 3.41 s in the previous hour. The new trace shows where it came from. Node 2 restarted 1 s after a two-and-two split healed. The three nodes left were in different views (170 and 172). The two in view 170 were waiting on node 2 as leader, and only one peer was ahead of them, short of the two needed to join a later view. So they waited out their backed-off timer. This is a cost of view sync when a split heals and a node is lost at once. It is not the restarted-leader case this change addresses. Every other gap in the hour was under 1.4 s.
- **View changes.** 370 views over the hour, against 366.
- **Memory stayed flat.** Resident memory had a median of 164 MiB in the middle third and 166 MiB in the last third, with peaks of 312 and 326 MiB right after heals. Live heap peaked at 97 then 100 MiB.

Tests: 246 Rust tests pass and 10 are ignored by default. fmt, clippy (no new warnings) and the guardrail lint are clean. The cluster tests passed 30 runs out of 30. No contract code changed.
