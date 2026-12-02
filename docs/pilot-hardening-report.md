# Pilot hardening report — 2026-12-01

**Confidential. Internal only.** Per dg's decision of 2026-12-01, nothing is deployed to a public
testnet before the filing receipts exist; every contract runs on the private local chain (Hardhat,
chain id 31337). Timing and memory numbers come from the shared 4-core development VM and are
regression baselines only, not reference-hardware measurements (A13).

This step closes the Phase 5 items that block a long-lived pilot and are ours to fix: P5-1
(replica memory grows without bound), P5-3 (checkpoint snapshot includes the journal ring) and
S6 (no node API for DA mode 1 exit paths).

## Result

| Item | Status | Evidence |
| :--- | :--- | :--- |
| **P5-1 Replica memory** | **Closed.** Replicas keep a fixed window behind the stable checkpoint; their retained state stays flat for the whole run. | `ff-soak 300`, `docs/evidence/pilot-hardening-soak.json`; `bounded_retention_with_checkpoint_catch_up` |
| **P5-3 Checkpoint snapshot** | **Closed.** Snapshots no longer carry the journal ring. | `Engine::checkpoint_image` |
| **S6 DA mode 1 node API** | **Built (dev API).** A node serves one account's exit path from the latest GLOBALLY_FINAL window; both SDKs verify it and turn it into a claim. | `/api/v1/exit/*`; `exit_path_from_latest_accepted_window`; `sdk/ts/test/exit-path.test.ts` |

### Soak: same 303-second run as Phase 5, before and after

| | Phase 5 | Pilot hardening |
| :--- | ---: | ---: |
| Requests committed | 5,620,690 | 5,440,293 |
| Batches | 252,713 | 253,625 |
| View changes | 2,157 | 2,059 |
| Proof windows certified / accepted on the modeled L1 | 281 / 280 | 272 / 271 |
| Receipts upgraded to GLOBALLY_FINAL | 5,603,586 | 5,423,621 |
| Checkpoint transfers to partitioned replicas | none (full log replay) | 42 shipped, 42 installed |
| Batches each replica holds at the end | 252,713 | 200 |
| Request digests each replica holds at the end | 5,620,690 | 3,652 |
| **Resident memory at 30 s / 150 s / 300 s** | **1.1 GiB / 5.1 GiB / 10.2 GiB** | **65 MiB / 76 MiB / 80 MiB** |
| Invariant violations | 0 of 10 counters | 0 of 11 counters |
| Wall time on the dev VM | 49.7 min | 53.1 min |

Same seed (0x5eed), load, faults (0.2% message loss, 42 rotating partitions, 33 breaker trips)
and window parameters. The request counts differ slightly because recovery now follows a
different path: partitioned replicas come back by checkpoint instead of replaying every batch,
and leaders ignore late votes for heights they already committed. The new eleventh counter,
receipts lost between the publisher and the gateway, is zero. Mempools drained.

The remaining growth (65 MiB to 80 MiB over 270 seconds) is the harness's own per-batch
bookkeeping, about 40 bytes per batch (the follower's state roots and the latency samples). The
replicas' retained state is constant: 200 batches, under 4,000 receipts and digests, at most 3
vote sets and one snapshot each, at the start of the run and at the end.

The cross-replica header check skipped 19,723 batches, the history replicas jumped over by
installing a checkpoint. Their state roots were still compared at the checkpoint and after it.

Totals: 143 Rust tests, 29 contract tests, 6 TypeScript SDK tests and 1 console unit test, all
passing. fmt, clippy (no float arithmetic) and the guardrail lint are clean.

## What changed

### Replica retention (P5-1)

- **Pruning.** When a checkpoint becomes stable (2f+1 matching votes), the replica drops batches,
  receipts, state roots and request digests older than `retain_batches` behind it (soak: 200
  batches, 8 checkpoint intervals). Vote sets are dropped once their height commits, view-change
  sets once the epoch moves on, and checkpoint votes once a newer checkpoint is stable.
- **Catch-up after pruning.** A replica that asks for batches its peer no longer holds is sent the
  stable checkpoint (2f+1-signed snapshot) and then syncs the remaining batches. The simulator
  now ships checkpoints as a bulk transfer with its own delay; before this change nothing consumed
  those requests. `install_checkpoint` no longer needs the donor's full log.
- **Replay protection without the full digest set.** Phase 5 refused a replayed request by keeping
  every committed digest forever. A request the engine executed, or whose nonce the account has
  since passed, can never execute again, so digests of those can be forgotten safely. The only
  committed requests a late replay could still land are ones rejected *ahead* of the account's
  nonce. The replica keeps exactly those (the "unspent" set), carries them in checkpoints, and
  drops each one as the account's nonce passes it. In the soak the set stays in single digits
  most of the time and drains after each burst.

### Checkpoints without the ring (P5-3)

A checkpoint is taken at a commit boundary, when the journal holds no live records. The snapshot
now keeps the journal's positions and drops the ring; installing it allocates a fresh ring.
Phase 5 had to shrink the soak's ring to 2^14 records to stay within memory; that workaround is no
longer needed for checkpoints.

### Exit paths for clients (S6, DA mode 1)

- `ff_settle::exit_archive::ExitArchive` keeps the exit trees of the newest windows (accepted or
  not, and always the newest accepted one) and answers path requests only for accepted windows.
- Dev API: `GET /api/v1/exit/latest` (window id, exit root, PI hash, L1 transaction) and
  `GET /api/v1/exit/path?account=…&token=…&domain=…[&window_id=…]` (the entry, its leaf and
  sibling hashes). Only the requested entry leaves the node; sibling hashes are keccak digests and
  reveal no other balances.
- TypeScript SDK: `parseExitPath`, `verifyExitPath`, `claimFromPath` and `ConsoleApi.exitPath`
  (fetches, parses and verifies, so a client caches only paths that check out). The Rust API test
  writes the served path to `sdk/golden/exit-path.json` and the SDK test replays it, so the two
  sides cannot drift.

## Open items

| # | Item | Detail | Next step |
| :--- | :--- | :--- | :--- |
| H-1 | **Replay of requests rejected ahead of the nonce** | The unspent set bounds replay protection by account state, not by time. A client that keeps sending requests with nonces far ahead of its account (each one committed and rejected) grows the set until its nonce catches up. The soak's clients resync, so it stays small; a hostile or broken client would not. | Either cap how far ahead of the account a nonce may be at ingress, or add a signed expiry to requests (wire change; touches both SDKs and the golden vectors). Ties into the P5-2 nonce decision. |
| H-2 | Exit-path access control | The dev API serves any account's path to any caller. | In the pilot, only the authenticated account owner may fetch its own path (same OIDC + WebAuthn front as P5-6). |
| H-3 | Harness bookkeeping | The soak keeps one state root and one latency sample per batch (about 40 bytes), so its own memory still grows by about 10 MB per 250,000 batches. | Bound if hours-long runs are needed (P5-5 covers harness speed). |
| P5-2, P5-4–P5-7 | Phase 5 items | Unchanged. | As in the Phase 5 report. |
| S1–S5 | Phase 4 items | Unchanged. S6 is now built for the dev API. | As in the Phase 4 report. |
