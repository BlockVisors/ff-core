# Phase 5 gate report — 2026-12-01

**Confidential. Internal only.** Per dg's decision of 2026-12-01, nothing is deployed to a public
testnet before the filing receipts exist; every contract runs on the private local chain (Hardhat,
chain id 31337). Timing numbers come from a shared 4-core development VM (Intel Xeon @ 2.10 GHz)
and are regression baselines only, not reference-hardware measurements (A13).

## Gate status (Arch §11.1, Phase 5)

| Gate | Status | Evidence |
| :--- | :--- | :--- |
| **End-to-end soak** | **Passed on the dev VM (local simulation).** 303 virtual seconds, seed 0x5eed: 5,620,690 requests committed through ingress admission, a 4-replica neighborhood with 0.2% message loss, 42 rotating replica partitions (2,157 view changes, 22,480 state transfers) and 33 forced breaker trips. 252,713 batches; 281 proof windows certified by 3 of 4 replicas; 280 accepted on the modeled L1; 5,603,586 receipts upgraded to GLOBALLY_FINAL, none early. **All 10 invariant counters are zero:** committed-log divergence, state-root divergence, settlement-follower root mismatch, revert-to-golden mismatch, conservation, certificate rejections, exit-proof failures, windows over T_max, premature global finality, batch gaps. Mempools drained. | `ff-soak 300`; `docs/evidence/phase-5-soak.json`; CI runs an 11-second version |
| Third-party audit sign-off | **Not started (founder action).** The readiness pack is ready for when firms are engaged under NDA after the filing receipts. The cryptographic audit's core subject waits on A9. | `docs/audit/README.md` |
| Live specimen capture (trademark SOU) | **Blocked.** It needs real customers on the live service. Console mockups and dev screens are not specimens. | — |
| Institutional testnet pilot | **Held** by the 2026-12-01 deploy decision. | — |
| Console (after design step) | **Built** on design spec v1.1 (OD-1). | `console/` |
| SDKs | **Built, internal only.** | `crates/ff-sdk`, `sdk/ts` |

Totals: 140 Rust tests, 29 contract tests, 4 TypeScript SDK tests and 1 console unit test, all
passing. fmt, clippy (no float arithmetic) and the guardrail lint are clean. CI adds `sdk-ts` and
`console` jobs. A Playwright smoke check opens all four views in both themes and checks the
mandatory elements, the 0px geometry and the console for errors.

## Defects the soak and fuzzer found (fixed)

1. **Replica crash (Phase 1 code).** At about 70 virtual seconds a leader panicked with "leader has
   a spec while collecting votes". A late Prepare vote completed a quorum after the leader had
   already dropped its speculative batch. The QC is still valid, so the leader now broadcasts it
   without a body, and replicas missing the body fetch it through sync. Regression test:
   `late_prepare_quorum_after_spec_dropped_does_not_panic` (fails on the old code). The 303-second
   run above uses the fix.
2. **Exit Mode stranded deposits (Phase 4 contracts).** A deposit made after the last accepted
   window is in the bridge's reserves but not in any exit leaf, so Exit Mode had no way to return
   it. `reclaimDeposit` returns such a deposit to its depositor in Exit Mode only, proven against
   the bridge's deposit chain, once per deposit. The new stateful fuzzer found this; it now ends
   every run with reserves at zero.
3. **Checkpoint memory.** Checkpoints clone the whole engine, journal ring included. With the
   test-sized ring (2^18 records) that came to 4.7 GB within 3 virtual seconds. The soak uses a
   2^14 ring; the replica should snapshot without the ring (open item P5-3).

## Open items

| # | Item | Detail | Next step |
| :--- | :--- | :--- | :--- |
| P5-1 | **Replica memory grows without bound** | RSS rose linearly from 0.25 GB to 10.9 GB over the 303 s run (~35 MB per virtual second at ~18,500 requests/s). Replicas keep the full log, every receipt and every committed digest; nothing is pruned behind stable checkpoints. | Prune the log and receipts behind the stable checkpoint and bound the digest set before any long-lived pilot. |
| P5-2 | **Strict nonces amplify one bad request** | With strictly sequential nonces, a request the sequencer skips (τ_v) or rejects as invalid makes every request that client already has in flight fail with a stale nonce. In the soak, 65,502 skips and 27,811 invalid signatures produced 542,215 stale-nonce rejects (9.6% of committed requests), even with clients resyncing once their in-flight requests settle. | Product decision: keep strict nonces (simplest, matches the D2 audit trail) or allow a small nonce window. Not urgent before a pilot. |
| P5-3 | Checkpoint snapshot includes the journal ring | See defect 3. | Snapshot excludes the ring. |
| P5-4 | **Soak workload is crude** | Clients use fixed limits, so over time resting orders hit the per-account cap: 41% of committed requests are `MaxOpenOrders` rejects and 35% are cancels of orders already gone. Only 12% succeed. The run tests consensus and settlement under load, not a realistic trading mix. | A replay of a recorded order flow or a market-maker model in `ff-soak`. |
| P5-5 | Harness speed (**3.1× faster, follow-up below**) | The single-threaded simulation ran about 10× slower than real time. | Now about 2× slower than real time on the dev VM. Hours-long soaks are practical; real-time speed needs the multi-process deployment on `perf`. |
| P5-6 | Console identity | A dev identity selector stands in for SSO/OIDC and hardware keys; the dev API signs approvals with synthetic ops keys on the approver's behalf. | Put OIDC + WebAuthn in front and move signing to the approver's wallet before the pilot. |
| P5-7 | Telemetry gaps in the console | Stale/torn read rate, classifier RTT vs D, ECE drift, τ_v skip rate, module fuel use and local commit latency show "—" with a reason: the dev soak has no sidecar, and the shared-memory counters are not exported yet (Arch §6.14). | Exporter for the hot-path counters. |
| S1–S6 | Phase 4 items | Unchanged. S6 (DA mode 1) now has client-side builders in both SDKs; the node API is still not built. | As in the Phase 4 report. |

## What was built

- **`ff-control`** (tenant control plane, Arch §6.12):
  - Tenants (OD-2 option A), users and roles. Approvers and admins need a registered hardware key.
  - API keys are trade-only by default. Withdrawal scope can only be granted through an approved proposal.
  - Config proposals: 2 of 3 ops keys, separation of duties (no self-approval), activation at least 8 batches ahead, expiry if not approved in time, and a replica-side `verify_signed_config`. Module changes map to the runtime's `ConfigRecord`.
  - Family 3 proposals are refused while it is in shadow mode.
  - Hash-chained audit log; edits, deletions and reordering are detected.
  - `redact` strips every `[TS]` name (from `config/ts-schema.json`) and derived names before anything is served.
- **`ff-console-api`**: dev-only, loopback-only. Serves the snapshot and a server-batched SSE stream, the control endpoints, and the credential passport from the attestor network's signed credential. Every response is redacted.
- **`console/`** (Next.js 15, React 19, Tailwind v4, Radix, self-hosted fonts; Next telemetry off):
  - Semantic state tokens on the spec v1.1 palette, both themes, 0px everywhere.
  - Twin Prisms mark.
  - All mandatory components: `FinalityBadge`, `ProofWindowMonitor`, `FirewallTelemetryPanel`, `CrucibleCredentialCard`, `TerminalConsentPanel`. The consent panel renders only in the dev gallery while Family 3 is in shadow mode.
  - The four App. A views. Every change goes through a proposal; threshold profiles are shown by name only.
  - Falls back to recorded fixtures when the API is down, and says so.
- **`ff-soak`**: the end-to-end harness described above, with a client model (unique order references, gateway retransmission after partitions, nonce resync after in-flight requests settle).
- **SDKs** (internal only until the filing receipts):
  - Rust `ff-sdk`: orders, finality rules (withdrawals locked until GLOBALLY_FINAL), window certificate checks, Exit Mode claims.
  - TypeScript `@ff-internal/sdk`: the same, plus a console API client.
  - Both are checked against `sdk/golden/vectors.json`.
- **Audit pack** (`docs/audit/`): scope, trust assumptions, invariant map, findings, auditor questions, and the inventory for the cryptographic audit.

## Guardrails kept

- No public deploy and no publication.
- `[TS]` values never reach the console; the server redacts and the tests check it.
- Family 3 stays hidden and its proposals are refused.
- No economics numbers until OD-6.
- Determinism is always stated with the WebAssembly-tier qualifier.
- Settlement privacy uses the required wording.
- Latency shows "not measured on reference hardware" instead of a number.

## Follow-up: P5-5, soak harness speed (2026-12-03)

A profile of the soak (callgrind, 1-second run) showed where the time went: 46% verifying request signatures (ed25519) and 34% verifying vote signatures (ECDSA). The same signatures were checked again by each of the four simulated replicas, by their shadow executions and by the follower. On real machines each replica verifies on its own. In the harness they now share the results:

- **Shared memo** (`ff_replica::memo::VerifyMemo`). It is keyed by SHA-256 of everything the check reads: for requests, the request, public key and signature; for votes and checkpoint votes, the signed message and signature. A signature check is a pure function of its inputs, so a hit returns exactly what the check would return.
- **Memory is bounded.** There are two generations of at most 32,768 entries. An entry that ages out is simply checked again.
- **Up-front verification.** Newly submitted requests are verified on the machine's cores (4 here) before the replicas run, so the replicas find the results in the memo.
- **Opt-in.** The replica code is unchanged unless the memo is set (`Replica::set_verify_memo`, `Sim::share_verification`). `SoakConfig::verify_threads = 0`, or `FF_SOAK_VERIFY_THREADS=0` for `ff-soak`, turns it off.

| 30-second soak, dev VM | Before | After |
| :--- | ---: | ---: |
| Wall time | 193 s | 62 s |
| Final state root, counters, latencies | | identical to main |
| Resident memory at 10 / 20 / 30 s | 71 / 77 / 94 MiB | 82 / 87 / 105 MiB |

The 5-second soak goes from 36 s to 12 s. Memory is about 11 MiB higher: the memo, the up-front batch, and the extra threads' allocator arenas. The memory figures in earlier soak reports were taken without the memo; set `FF_SOAK_VERIFY_THREADS=0` to compare like for like.

What is left in the profile, single-threaded: ECDSA vote verification at the leader (20%), vote signing (13%), the clients' own request signing (12%) and SHA-256 request digests (11%). These are the next candidates if a faster harness is needed. Real-time speed and torn-read measurements (T-1) still need the multi-process deployment on `perf`.

Tests: `memo_returns_what_the_check_returns` (a valid signature moved onto another request does not hit), `memory_is_bounded_and_aged_entries_are_checked_again`, and `shared_verification_changes_nothing_but_speed` (a short soak with the memo on and off gives the same report). 171 Rust tests pass. fmt, clippy (no new warnings) and the guardrail lint are clean.

## Follow-up: 900-second soak (2026-12-04)

The longest end-to-end soak so far: the same scenario as the gate run (seed 0x5eed, 30 requests per virtual millisecond, 0.2% message loss, a replica partition every 7 s, a forced breaker trip every 9 s, 2 s modeled L1 delay), three times as long, on the code merged in P5-5. It ran in 44.5 minutes of wall time on the dev VM, so the harness now runs about 3× slower than real time on this workload.

| | Gate run (303 s, 2026-12-01) | This run (903 s) |
| :--- | ---: | ---: |
| Requests committed | 5,620,690 | 14,950,186 |
| Batches committed (each replica) | 252,713 | 763,366 |
| Proof windows certified / accepted on the modeled L1 | 281 / 280 | 748 / 747 |
| Receipts GLOBALLY_FINAL (none early) | 5,603,586 | 14,948,996 |
| View changes (epochs) / state transfers | 2,157 / 22,480 | 6,038 / 7,897 |
| Breaker trips | 33 | 100 |
| Simulated commit latency p50 / p99 / max | 281 µs / 399 µs / 141 ms | 294 µs / 425 µs / 301 ms |
| Resident memory at the end | 10.9 GB | 130 MiB |
| Invariant counters above zero | 0 of 10 | **0 of 12** |

**All 12 invariant counters are zero**: the 10 from the gate run plus `receipts_lost` and `liveness_stall`, added since. Mempools drained, all four replicas end on the same batch count, and the final state root is `0xdb794f6d…c2d00a`.

**Memory.** Resident memory reaches 109 MiB at 60 s and 118 MiB at 120 s, then rises slowly to 130 MiB at 900 s (peak 136 MiB at 720 s). That is about 0.8 MiB per virtual minute after the warm-up, against 35 MB per virtual second in the gate run (P5-1). The run cannot tell a slow leak from allocator fragmentation and the gateway's retained-ID set (peak 103,593 entries, 85,171 at the end). A run several hours long is the way to tell; it is not needed before the pilot.

**Other observations.**

- Worst-case commit latency doubled to 301 ms. It falls on a partition overlapping a breaker trip, which is more likely to happen over a longer run. The p50 and p99 barely moved.
- There were fewer state transfers than in the gate run (7,897 against 22,480), even though this run was three times as long. 128 of them were checkpoint transfers. I have not traced why the count fell; the checkpoint and pruning work merged since the gate run is the likely cause, but that is unconfirmed.
- The gateway answered 391 duplicate submissions from its retained set and 0 from committed-ID stubs (G-1).
- Stale-nonce rejects are 9.2% of committed requests, in line with P5-2.

These are simulation figures on the shared dev VM, not reference-hardware measurements (A13).

**Running long soaks here.** The first two attempts stopped at 120 virtual seconds with no violations. Both times the cause was the development machine being reclaimed while idle, not the harness. A long run has to be kept attended, or run on `perf`.

Evidence: `ff-soak 900`; `docs/evidence/phase-5-soak-900s.json` (full report, including resident memory once per virtual second).

## Follow-up: memory creep in the 900-second soak (2026-12-04)

**Result: not a leak.** In the 900-second soak, resident memory rose by about 0.8 MiB per virtual minute after warm-up. A new example, `heap_growth`, runs the same soak (seed 0x5eed) under jemalloc. Every 30 virtual seconds it records the bytes the program actually holds, alongside the allocator's pages and the process RSS.

| 600-second soak under jemalloc, 30 s to 600 s | Live heap | Process RSS |
| :--- | ---: | ---: |
| Range | 70 to 83 MiB | 88 to 99 MiB |
| Mean | 75 MiB | — |
| Trend (least-squares) | −0.1 MiB per minute | −0.1 MiB per minute |

The live heap is flat from 30 s onward: nothing the soak keeps (log, receipts, digests, gateway cache, signature memo) grows. Under jemalloc, RSS stays flat too, at about 90 MiB. Under the default glibc allocator, the 900-second run reached 125 MiB at 600 s and kept rising. So the creep is in the allocator, not in memory the program holds. The most likely cause is glibc keeping freed pages in its per-thread arenas: the up-front verification threads from P5-5 add arenas. That mechanism is inferred, not measured. The run had 0 violations.

What it means for the pilot: nothing blocks. If a long-running replica shows the same drift, there are two ways to fix it. One is to run it with jemalloc, which this example shows works with no code change beyond the allocator line. The other is to cap glibc's arenas (`MALLOC_ARENA_MAX`). The choice belongs to the deployment work, so this change does not switch the allocator anywhere.

`jemalloc` is a dev-dependency of `ff-soak` only, used by this example. No library or binary changes allocator.

Evidence: `cargo run --release -p ff-soak --example heap_growth -- 600`; `docs/evidence/phase-5-heap-growth-600s.csv`.
