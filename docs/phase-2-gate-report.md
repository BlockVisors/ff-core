# Phase 2 gate report — 2026-11-30

**Confidential. Internal only.** Family 3 material is Batch 2 and must not circulate before its
filing receipts. Timing numbers come from a shared development VM and are regression baselines
only (A13). Family 3 runs in **shadow mode only**: nothing it computes reaches live quoting.

## Gate status (Arch §11.1, Phase 2)

| Gate | Status | Evidence |
| :--- | :--- | :--- |
| Longest hot-thread stall over 1,000 model/config swaps (target zero) | **Met on dev VM.** About 5 million admit-path reads each run (config load plus three verdict lookups). p99.9 was 258 ns with no swaps and 370 ns during 1,000 swaps. Readers never take a lock. The max outliers (0.4 ms and 1.2 ms) show up in both runs, so they are VM preemption, not swaps. A no-swap tail on the `perf` rig is needed to separate the two cleanly. | `ff-judgment` `thousand_swaps_under_load_no_hot_thread_stall` |
| Breaker trips under an injected miscalibrated model | **Met.** A calibrated stream does not trip it. A model stating 0.95 while right 40% of the time trips it on calibration drift, and it does not re-arm until a full quiet window passes. A quarantine-fraction spike also trips it. | `breaker_trips_on_injected_miscalibration_and_rearms`, `breaker_trips_on_quarantine_fraction` |
| Provider swap with zero hot-path stall; vendor-down drill falls back within one Δ | **Met.** When the primary is unavailable, or answers after its deadline D, the deterministic baseline writes verdicts in the same cycle. | `provider_down_drill_falls_back_within_one_cycle` |
| ECE/Brier per provider | **Reported** on a synthetic frame: owned encoder (reference weights) ECE 143,083 ppm, Brier 71,428 ppm; baseline ECE 255,557 ppm, Brier 82,629 ppm. Meaningful numbers need trained weights and real labels. | `ece_and_brier_per_provider_are_reported` |
| F3 adversarial influence bound across k_min terminals | **Met.** 2,000 randomized trials, n = 10–99 terminals, 10–25% tail trim, up to the trimmed count of compromised terminals reporting the extreme value: the aggregate always stayed inside the honest terminals' range (worst shift 3,437/65,536 vs the honest-only mean). | `ff-f3-agg` `adversarial_influence_is_bounded_by_honest_range` |
| F3 terminal proving time | **Software only.** Window close (derive, erase, sign, simulated quote) took p50 24 µs and p99 37 µs on the dev VM. A hardware TEE quote and the D11 terminal check need real devices. | `terminal_report_time_on_dev_vm` |
| F3 shadow-mode outcome study | **Not started.** It needs consented operators and privacy counsel sign-off. The limiter's output type cannot be passed into any live parameter, so shadow mode is enforced by the compiler. | — |

Totals: 93 tests passing, 0 failing. fmt, clippy (no float arithmetic) and the guardrail lint are clean.

## What was built

- `ff-judgment-api`: provider trait, ≤ 400-token snapshot frames (56 flows max), deterministic baseline provider.
- `ff-judgment` (`ffd-judgment`):
  - Owned-encoder reference backend: integer, encoder-only, a single forward pass with frame context.
  - Platt and isotonic calibration per model version, plus ECE and Brier scoring.
  - Per-key hysteresis (CLEAR → WATCH → CONFIRMED → RELEASING).
  - Supervisor covering quarantine fraction, calibration drift and clock regression.
  - `ConfigCell`: one atomic swap, a resident prior value for rollback, and freeing only after every hot thread passes its epoch mark.
  - Standby acceptance checks and the single verdict writer, which enforces TTL ≥ (m+1)Δ + D.
  - Copy-on-write shadow execution and a hash-chained calibration store.
- `ff-f3-terminal`: simulated secure element. It refuses data without consent, erases raw samples every window, derives a 4–8 bit arousal index against a rolling personal median baseline, and signs and attests reports. Revocation stops reports and purges the baseline.
- `ff-f3-agg`: signature, attestation allow-list, replay and freshness checks; k_min floor; integer trimmed mean; asymmetric smoothing. Individual indices are discarded after each update.
- `ff-f3-limiter`: separate crate depending only on `ff-types`. It clamps to [S_min, S_max] and ±ρΔ, outputs an `Anchored` value expiring 2–4 × Δ_b after capture, and returns a shadow-only type.
- Guardrail lint: new crate-graph rules. The limiter can't depend on aggregation, nothing can consume Family 3 crates, and only judgment crates can use judgment code. Verified by adding a forbidden edge and watching the lint fail. `[TS]` register extended with the new tuned parameters (names only).

## Decisions and open items

| # | Topic | What I did | Needs |
| :-- | :--- | :--- | :--- |
| Q1 | **Owned encoder** | Integer reference architecture behind the provider trait, with synthetic test weights. | The trained 2–8 layer transformer (ONNX/TensorRT), training data and real labels. This is the ML engineer's Phase 2 work, and the weights are `[TS]`. |
| Q2 | **Breaker open with a CONFIRMED key** | Follows the `admit()` order literally: classifier quarantine is suspended, so the request falls through to the pre-filter rules (forward unless soft or hard thresholds trip). | **Decided by dg (2026-11-30):** keep as built. With the breaker open, a CONFIRMED key falls through to the pre-filter rules and forwards unless a threshold trips. Delaying CONFIRMED keys was not chosen. |
| Q3 | **Jev adapter** | Not built. | OD-4 says only after vendor terms are signed. |
| Q4 | **TEE quote** | Simulated in software with a platform key; the report format is final. | A hardware TEE and the D11 check before any terminal leaves the lab. |
| Q5 | **Family 3 leaving shadow mode** | Not possible in this code. | Privacy counsel sign-off, the D11 terminal check and the outcome study (Arch §6.11). |

## Not done yet

- IPC between ingress, sidecar and writer processes (UDS or shared-memory rings). Components are libraries tested in-process.
- JudgmentRecords sequenced through the Family 2 log for strategy modules (the second "door"), and Family 3 `ParamUpdate` records that followers recompute. Both belong with the Phase 3 strategy runtime.
- Loom model checking of `ConfigCell` and the verdict seqlock (stress tests only so far).
