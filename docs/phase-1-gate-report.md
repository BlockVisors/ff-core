# Phase 1 gate report — 2026-11-30

**Confidential. Internal only.** All timing numbers below come from a shared development VM or a
simulated network. They are regression baselines, not performance claims, and must not appear in
external material until measured on the `perf` reference rig (A13).

## Gate status (Arch §11.1, Phase 1)

| Gate | Status | Evidence |
| :--- | :--- | :--- |
| Sequencer stall bounded by τ_v | **Met on dev VM.** 40,000 tickets through 4 verify workers with injected 6 ms stalls, τ_v = 5 ms: no head-of-line wait past τ_v before a skip (assert), worst observed skip age 5.46 ms (0.46 ms of OS scheduling over τ_v). | `ff-seq` `zero_lost_tickets_under_races` |
| Zero lost tickets under fuzzed CAS races | **Met.** Every ticket consumed exactly once in strict order (39,227 valid, 394 invalid, 379 skipped); a bad signature was never accepted; late workers lose the CAS cleanly. | same test |
| 0% replica divergence on long replay | **Met in simulation.** 4 replicas, 12,000 signed requests, 300 batches, 0.2% message loss: identical header chains and state roots at every batch. 24-seed sweep with 0–1% loss and a rotating Byzantine leader (bad result, equivocation, silence): 753 batches, 0 divergences. Final state root identical on x86_64 and aarch64 (aarch64 emulated under QEMU). | `ff-replica` tests `long_replay_zero_divergence`, `seed_sweep_safety` |
| View change with undo-journal revert vs golden root | **Met.** Every revert in every run is checked against the last committed state root; 0 mismatches. A bad-result leader is detected by all followers, replaced, and its speculative batch reverted. | `bad_result_leader_triggers_view_change_and_clean_revert` |
| Local commit latency measured | **Simulation only.** p50 295 µs, p99 396 µs under a 20–100 µs one-way network model. Real numbers need the `perf` rig. | `long_replay_zero_divergence` output |
| Verdict lookup p50/p99/p99.9 | **Dev VM only.** Three-lookup `admit()`: p50 ≈ 110–140 ns, p99 ≈ 230–270 ns, p99.9 ≈ 400–420 ns, including timer overhead. | `ff-ingress` `admit_latency_on_dev_vm` |

Also covered: checkpoint state transfer (a partitioned replica restores a 2f+1-signed snapshot and
catches up to the same root), deterministic re-runs (same seed, same history), finality receipts
only for committed requests and identical across replicas, order-book properties over 36,000 random
requests (conservation, nonce monotonicity, determinism, exact undo).

Totals: 66 tests passing, 0 failing. fmt, clippy (no float arithmetic) and the guardrail lint are clean.

## Design calls made in this phase

| # | Topic | What I did | Why |
| :-- | :--- | :--- | :--- |
| P1 | **When LOCALLY_FINAL is released** | Two phases: a prepare QC (2f+1 votes) locks the batch, then a commit certificate (2f+1 acknowledgements) advances `commit_idx` and releases receipts. | With a single QC, a batch whose QC only the old leader saw could be dropped in a view change after clients saw it as final. Two phases rule that out. Costs one extra message round. **Decided 2026-11-30 by dg: keep two rounds; P2–P4 accepted as recommended.** |
| P2 | **Leader verify-timeout decisions** | The batch carries the leader's SKIPPED marks; followers replay them and re-verify every other signature. | A τ_v timeout depends on the leader's timing, so followers cannot recompute it. |
| P3 | **Undo journal contents** | Before-images use internal record kinds in the same 64-byte delta ring as the client-visible results. | Keeps one ring as the plan describes; results alone cannot restore links and balances. |
| P4 | **`batch_chain_commitment`** | SHA-256 chain placeholder. | The Poseidon-family permutation waits on the cryptographer (A9). |

## Not done yet (Phase 1 follow-ups)

- Out-of-window prices are rejected. The outer ordered tree with bounded recentering is still to build.
- One batch in flight (W = 1). The plan allows up to 16.
- A replica that falls behind on view numbers catches up by state sync on its timer, not by epoch sync.
- No network transport, DPDK ingress, `ffd-hardgate` process or shared-memory IPC yet. Components are libraries tested in-process.
- No order gateway (FIX/WebSocket). Receipts are built, but not yet streamed.
- Loom/Miri model checking of the seqlock and CAS paths (stress tests only so far).
- Matching allocates a small `Vec` per request for fills. That's fine for tests but must go before `perf` measurements.
