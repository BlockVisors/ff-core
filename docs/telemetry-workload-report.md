# Telemetry and workload report — 2026-12-02

**Confidential. Internal only.** Per dg's decision of 2026-12-01, nothing is deployed to a public
testnet before the filing receipts exist; every contract runs on the private local chain (Hardhat,
chain id 31337). Timing and memory numbers come from the shared 4-core development VM and are
regression baselines only, not reference-hardware measurements (A13).

This step closes three more Phase 5 / pilot-hardening items that are ours to fix: P5-7 (hot-path
counters not exported), P5-4 (crude soak workload) and H-3 (soak bookkeeping grows per batch).
Running the new workload for five minutes also found two real defects, both fixed below.

## Result

| Item | Status | Evidence |
| :--- | :--- | :--- |
| **P5-7 Telemetry exporter** | **Built.** Lock-free counters and fixed-bucket histograms on the hot path; Prometheus text at `/api/v1/metrics`; the console now shows stale/torn verdict reads, τ_v skip rate and local commit latency instead of "—". | `crates/ff-telemetry`; `hot_path_counters_classify_every_lookup`; console smoke |
| **P5-4 Workload** | **Built.** Market makers quote a ladder around a drifting reference price and requote stale quotes; takers cross with IOC orders or rest passive limits. Every client tracks its own resting orders from committed outcomes. 81% of committed requests now succeed (Phase 5: 12%). | `crates/ff-soak/src/clients.rs` |
| **H-3 Harness growth** | **Closed.** Follower roots, window rows and latency samples are bounded; resident memory stays between 54 and 71 MiB for the whole run. | `docs/evidence/telemetry-workload-soak.json` |

### Soak: 303 seconds, same seed, faults and window parameters as before

| | Pilot hardening (old workload) | This step (maker/taker workload) |
| :--- | ---: | ---: |
| Requests committed | 5,440,293 | 3,928,274 |
| Committed requests that succeeded | 12% | 81% |
| Rejected: open-order cap / stale nonce / unknown order / post-only would cross | 41.5% / 9.5% / 34.8% / 0.2% | 0% / 8.8% / 3.5% / 4.9% |
| Batches | 253,625 | 258,237 |
| Proof windows certified / accepted | 272 / 271 | 197 / 197 |
| Receipts GLOBALLY_FINAL at the end | 5,423,621 | 3,928,274 (all) |
| Checkpoint transfers | 42 | 42 |
| Resident memory at 30 s / 150 s / 300 s | 65 / 76 / 80 MiB | 59 / 64 / 66 MiB |
| Invariant violations | 0 of 11 | 0 of 12 (new: liveness stall) |
| τ_v skip rate (new counter) | — | 1.17% |
| Sim commit latency p50 / p99 (bucketed) | 290 / 401 µs | 294 / 425 µs |
| Wall time on the dev VM | 53.1 min | 33.0 min |

Fewer requests commit because clients now behave like clients. They wait out a resync after a
stale-nonce reject, and they give up on requests that get no answer (677 time-outs). They also
send fewer requests that the book turns away. 19.6% of traffic is quarantined at ingress by
design (two of the sixteen traders carry a CONFIRMED verdict). The latency figures are the
simulated network, not hardware.

Stale and torn verdict reads are both zero in the soak. That is expected and not a measurement
of production: the sidecar refreshes verdicts well inside their TTL, and the soak is
single-threaded, so a reader can never meet a line under write. The torn-read counter is
exercised by the multi-threaded verdict-table test, which checks that every lookup is classified
exactly once while a writer races the readers.

Totals: 148 Rust tests, 29 contract tests, 6 TypeScript SDK tests and 1 console unit test, all
passing. fmt, clippy (no float arithmetic) and the guardrail lint are clean. The Playwright smoke
check passes on all views against the live dev API.

## Defects found and fixed

1. **A replica that missed checkpoint votes never pruned (pilot-hardening code).** Suppose a
   replica is partitioned while its peers vote a checkpoint stable. When it catches up by sync, it
   has the batches but never sees 2f+1 votes for that checkpoint, so it keeps everything until a
   later checkpoint happens to collect all four votes. The new workload made this visible as a
   replica holding 163 batches against a bound of 127. Peers now re-send the votes of their stable
   checkpoint with every sync response.
2. **The first five-minute run stalled at 13 virtual seconds (client model).** After a
   stale-nonce reject, a client resyncs to the account's nonce and sends again. When the new
   request was the same cancel as before (same order, same nonce), it was byte-for-byte the
   request already committed and rejected. The replicas correctly refused it as a duplicate. The
   client never heard back and waited forever. Within a few seconds every client was stuck, and
   the run stopped committing without breaking any safety invariant. Clients now give up on
   in-flight requests after 2 s without progress and resync. The soak now counts any 5-second
   stretch under load with no commit as a **liveness violation**, so a stall like this fails the
   run instead of passing quietly.

## Open items

| # | Item | Detail | Next step |
| :--- | :--- | :--- | :--- |
| H-1 | **Requests are not unique by construction** (sharpened) | Besides the growth of the unspent set noted in the pilot-hardening report, defect 2 shows the other side. An honest client that re-sends the same intent at the same nonce produces a request identical to one already committed, and no node can tell it from a replay. Today the client only learns by timing out. | A signed expiry or a client request id in the wire format (both SDKs and the golden vectors change), or a gateway answer "duplicate of committed request X" that carries the earlier receipt. Decide together with the P5-2 nonce question. |
| T-1 | Torn reads in the multi-threaded deployment | The counters exist and are tested under contention; the soak cannot produce torn reads. | Read them on the real multi-process deployment on `perf` (P5-5). |
| T-2 | Classifier RTT, ECE drift, module fuel | Still "—": the dev soak has no classifier sidecar and runs no strategy modules. The histogram type is ready for them. | Wire them when the sidecar and module runtime join the soak. |
| H-2, P5-2, P5-5, P5-6 | Earlier items | Unchanged. | As in the earlier reports. |
