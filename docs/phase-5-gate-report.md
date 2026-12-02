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
| P5-5 | Harness speed | The single-threaded simulation runs about 10× slower than real time (303 virtual seconds took 49.7 minutes), so an hours-long soak needs a faster harness or the real multi-process deployment on `perf`. | Split replicas across threads, or run on reference hardware. |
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
