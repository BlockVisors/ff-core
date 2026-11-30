# Phase 0 gate report — 2026-11-30

**Confidential. Internal only.** Evidence files: `docs/evidence/`.

## Gate status

| Gate (Arch §11.1) | Status | Evidence |
| :--- | :--- | :--- |
| 100% cross-machine Crucible digest parity | **Partly met.** x86_64 Linux and aarch64 Linux produce bit-identical `state_digest`, fuel totals and IDs over 20,000 records with a float- and NaN-heavy reference module. The aarch64 run was under QEMU user-mode emulation (real Cranelift aarch64 code, emulated CPU), so it is not hardware evidence. | `docs/evidence/parity-2026-11-30-*.json`; `scripts/parity-compare.py` prints `PARITY: 100%` |
| 0% native-vs-circuit root divergence | **Partly met.** 20,000 random transitions (19,633 applied, 367 correctly rejected): 0 divergences between native roots, a witness-replay model that recomputes every root from sibling paths (the circuit's tree-update constraint), and full rebuilds every 1,000 steps. Conservation held on every step. The real circuit does not exist yet; it plugs into the same `RootModel` trait. | `crates/ff-accum/tests/long_replay.rs` |
| Baseline single-chain fold time | **Blocked** on the cryptographer choosing the folding scheme and hash (A9). | — |
| Repo, CI, guardrail lint | **Done**, except there is no repository yet. Lint reports 0 findings on this tree. | `.github/workflows/ci.yml`, `ff-guardrail-lint` |
| Trade-secret config store | **Schema and loader done.** The sealed store itself (vault or HSM-backed) is not chosen yet. | `config/ts-schema.json`, `ff-sealed-config` |

Test totals: 40 passing, 0 failing; `cargo fmt --check` and `clippy -D clippy::float_arithmetic` clean.

## What's needed to close the gate

1. `rig-0` hardware: real Intel, AMD and ARM64 machines on two OS builds, running `ff-parity` and
   `parity-compare.py`. The CI matrix (Linux x86_64 and arm64, macOS arm64, Windows x86_64) gives an
   earlier signal as soon as a private repo exists.
2. The independent cryptographer fixes the circuit hash and folding scheme (A9). The accumulator
   swaps `Sha256Placeholder` for that hash, the circuit is wired in as a `RootModel`, and the replay
   reruns unchanged.

## Decisions and conflicts for the founder

| # | Issue | What I did | Recommendation |
| :-- | :--- | :--- | :--- |
| C1 | **OIM/LEC scale.** Plan §6.8 stores scores in ten-thousandths (0–1,000,000). The frozen p9 payload format 1 uses hundredths (0–10,000; the golden vector has 9420). | The scorer computes at plan precision and floors to hundredths when it builds the payload, so format 1 bytes are unchanged. | **Decided 2026-11-30 by dg:** keep format 1 (hundredths) and floor from full precision. Revisit only via a new payload format before the first production credential. |
| C2 | **Digest naming.** Plan §6.7 says SHA-256 for the payload digest; p9 locked EIP-191 over keccak256 for attestor signatures. | `state_digest` and the corpus root use SHA-256 (attestors compare these bit-for-bit). Signatures stay keccak256/EIP-191 per p9. | Record this split in the D-log so the two hashes aren't confused later. |
| C3 | **Small-sample ECE bound.** The plan asks for "a conservative upper bound when N_p < N_min" but gives no formula. | ECE is rounded up, then `c/√N` is added when N < N_min, capped at 1. `c` and `N_min` are `[TS]`. | Confirm the form, or name the bound you want. |
| C4 | **FILL scope.** The Phase 0 accumulator models a resting sell order hit by a taker. | Buy-side mirror deferred. | Lands with the Phase 1 state machine. |
| C5 | **Guardrail lint on the design files.** Running the lint on `design-pitch-v1.1/` gives 29 hits. The ones I checked are guidance that quotes the banned phrases (for example "do not say ..."). | Nothing changed there. | Add a quote marker for guidance text before those files move into a repo. |

## Not built in Phase 0 (by design)

Sequencer, order book, BFT replication and ingress (Phase 1); classifier sidecar and hot-swap
(Phase 2); attestor network and registry (Phase 3); circuits, prover and Base contracts (Phase 4);
console (Phase 5).
