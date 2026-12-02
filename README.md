# ff-core — Phase 0 foundations and Phase 1 execution core

**Confidential. Internal only.** Contains Family 6 (Batch 1) and Family 4 (Batch 2) implementation
detail. Do not publish, demo or circulate until the relevant USPTO filing receipts exist (Arch §12).
Trade-secret (`[TS]`) values are never in this tree; they load at runtime from the sealed store.

Build plan: `Future Flash Platform Build Architecture Plan (v1.1 build).md`, Phase 0 (§11.1).
Gate status and open decisions: [`docs/phase-0-gate-report.md`](docs/phase-0-gate-report.md), [`docs/phase-1-gate-report.md`](docs/phase-1-gate-report.md).

## Crates

| Crate | What it is | Plan ref | Claims it supports (private map, §12) |
| :--- | :--- | :--- | :--- |
| `ff-types` | 64-byte `ReorderSlot`, `VerdictEntry`, `DeltaRecord` with compile-time size/align/offset checks; ticket-conditioned CAS state word; fixed-point types; `Anchored<T>` capture-anchored expiry | §3 I4/I5/I7, §7.1–7.3 | Family 2 (slot, CAS), Family 1 (verdict entry, expiry) |
| `ff-wasm-runtime` | Wasmtime 27.0.0 pinned; fuel metering; virtual clock `now() = t0 + ⌊fuel/R_v⌋`; per-record SplitMix64; import whitelist; memory cap; `cost_model_id`, `host_interface_id` | §6.6 | Family 6 |
| `ff-crucible-harness` | Two fresh-engine runs per submission, bit-identical outcome and `state_digest` check, critical-failure rules, corpus Merkle root, normative 183-byte `AttestationPayload` (byte-identical to the p9 golden vector); `ff-parity` gate tool | §6.7, §7.6 | Family 6 |
| `ff-crucible-score` | Integer equal-count-bin ECE (rounded up), small-sample bound, OIM, LEC | §6.8 | Family 6 |
| `ff-economics` | D5 multiplier, display/simulation only; nothing may depend on it (lint-enforced) | §6.8, OD-6, D14 | none (kept out of claims) |
| `ff-accum` | Accounts + orders sparse Merkle trees, totals, Σ; exact sibling witnesses; differential harness; hash behind a trait (SHA-256 placeholder until A9) | §6.9 | Family 4 (Batch 2) |
| `ff-sealed-config` | `[TS]` register (names only, `config/ts-schema.json`), sealed-bundle loader (integers only, no unknown or missing keys, redacted `Debug`), leak scanner | §3 I9, §12 | — |
| `ff-wire` | Canonical v1 request encoding, Ed25519 request signatures, batch verification | §6.3, §6.12 | Family 2 |
| `ff-seq` | Ticketed reorder buffer (64-byte slots as atomic words), cold signature ring, verify-worker CAS, bounded-wait sequencer with τ_v skip | §6.3, §7.1 | Family 2 (Claims 1, 15) |
| `ff-book` | Integer price-time order book (ladder window + bitmaps, index-linked slab, open-addressed ID map), sequenced risk, fees, before-image undo journal in the 64-byte delta ring | §6.4, §7.3 | Family 2 (Claim 38) |
| `ff-replica` | n = 3f+1 execute-then-agree BFT: D9 header with dual commitments, follower re-verification, two-phase QCs (secp256k1), view change with journal revert, checkpoints, state transfer, finality receipts; deterministic network simulator | §6.5, §7.4, §7.5 | Family 2 (Claims 39–40) |
| `ff-ingress` | Rolling-counter pre-filter, lock-free seqlock verdict table, `admit()` disposition, quarantine ring (static verdicts in Phase 1) | §6.1, §7.2 | Family 1 |
| `ff-hardgate` | Classifier-independent hard-limit gate (separate process; nothing may depend on it) | §6.1 item 5, I2 | Family 1 |
| `ff-guardrail-lint` | CI gate: Appendix B copy rules, `[TS]` leaks, forbidden crate edges (judgment, economics, hard-gate) | §3 I1/I2/I10, App. B | — |

## Run

```sh
cargo test --workspace --release            # 66 tests
cargo test -p ff-accum --release            # 20,000-transition replay, 0 divergences
cargo test -p ff-replica --release -- --nocapture   # BFT simulation: replay, Byzantine leaders, partitions
cargo run -q -p ff-guardrail-lint -- .      # must print 0 findings
cargo run --release -q -p ff-crucible-harness --bin ff-parity -- 20000 > parity-$(hostname).json
python3 -I scripts/parity-compare.py parity-*.json    # Phase 0 cross-machine gate
```

Toolchain is pinned in `rust-toolchain.toml` (1.97.0). CI is in `.github/workflows/ci.yml`; its
parity job runs the gate on Linux x86_64, Linux arm64, macOS arm64 and Windows x86_64.

## Rules this tree enforces

- No `f32`/`f64` arithmetic in host code (`clippy::float_arithmetic` denied workspace-wide). Guest
  Wasm may use floats; NaN canonicalization keeps them deterministic.
- `unsafe` is forbidden workspace-wide.
- Synthetic test parameters sit between `ff:synthetic-begin` / `ff:synthetic-end` markers (or on a
  line tagged `ff:allow-synthetic`). They are deliberately not production values; review every use.
- Latency, fuel-to-time and gas figures are targets until measured on reference hardware (A13).
