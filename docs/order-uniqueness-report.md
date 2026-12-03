# Order uniqueness and forced-queue report — 2026-12-02

**Confidential. Internal only.** Per dg's decision of 2026-12-01, nothing is deployed to a public
testnet before the Batch 1 filing receipts exist; every contract runs on the private local chain
(Hardhat, chain id 31337). Timing and memory numbers come from the shared 4-core development VM
and are regression baselines only, not reference-hardware measurements (A13).

This step carries out dg's two decisions of 2026-12-02 (response to the H-1 / P5-2 numbering
questions): per-account nonce plus a signed expiry instead of a standalone request id, with a
gateway that answers exact retries with the earlier receipt; and a forced queue limited to
WITHDRAW and CANCEL, capped at two active entries per address, behind a refundable bond.

## Result

| Item | Status | Evidence |
| :--- | :--- | :--- |
| **H-1 Request uniqueness** | **Closed.** Every request signs `expires_at_ns`. A request is valid only in a batch whose time is at or before its expiry, and at most `MAX_TTL_NS` (60 s) ahead of it. Two requests from the same account at the same nonce are distinct unless the client re-signs the same bytes, and those bytes stop being valid at expiry. | `ff-wire` format 2; `signed_expiry_bounds_validity_and_replays` |
| **P5-2 Unspent-set growth** | **Closed.** Requests committed ahead of their account's nonce now leave the unspent set once batch time passes their expiry. Mempool entries past expiry are evicted every 100 ms. | `unspent_set_pruned_after_expiry`; soak gauges below |
| **Gateway DUPLICATE_COMMITTED** | **Built.** The gateway keeps each released receipt by request digest until the request expires. A byte-identical retry gets that receipt back instead of a silent drop; a retry after expiry gets EXPIRED. Soak clients now re-send their last request once before giving up. | `crates/ff-replica/src/gateway.rs`; `duplicate_committed_until_expiry_then_expired` |
| **Encoders and golden vectors** | **Updated.** Rust (`ff-wire`) and TypeScript (`sdk/ts/src/orders.ts`) encode the same 52 bytes under domain `ff-request/v2`; `sdk/golden/vectors.json` regenerated and checked by both. The TS test also checks that extending a signed expiry breaks the signature. | `ff-sdk` vectors test; 6 TS tests |
| **Forced queue** | **Tightened.** WITHDRAW (1) and CANCEL (2) only, as before. The cap is now the constant `MAX_ACTIVE_FORCED = 2` (it was a constructor argument set to 3 in tests). Each proof window reports one verdict byte per covered entry, bound into the coverage chain: APPLIED refunds the bond, INVALID retains it for the protocol fee reserve. | `SettlementVerifier.sol`; 30 contract tests |

### Wire format v2

```
format(1)=2 ‖ trader_handle(4) ‖ nonce(8) ‖ market_id(4) ‖ side(1) ‖ order_type(1) ‖ kind(1) ‖
price_ticks(8) ‖ qty(8) ‖ client_ref(8) ‖ expires_at_ns(8)          52 bytes, big-endian
digest = sha256("ff-request/v2" ‖ enc)
```

The hot `ReorderSlot` is unchanged at 64 bytes (D15). The cold signature slot stays 128 bytes:
pubkey 32, expiry 8, a 24-byte digest prefix (was 32) and the signature 64. The sequencer reads
the expiry from the cold slot, so the hot path gains no field.

### Verdict rules (one function for leader, followers and the soak follower)

`ff_replica::replica::verdict(request, skipped, batch_time_ns)` checks, in order: τ_v skip, then
expiry, then signature. Expiry rejects come before the account and nonce checks in the engine, so
an expired or too-far request never consumes a nonce and the client can re-sign at the same nonce.
`RejectReason::Expired` and `RejectReason::ExpiryTooFar` are new receipt reasons.

### Circuit constraint (to be built with the step circuit; blocked on A9)

There is no step circuit yet, so the expiry check exists natively only. The circuit must enforce,
for every request it applies in a batch with committed header time `batch_time_ns`:

1. `batch_time_ns <= expires_at_ns <= batch_time_ns + MAX_TTL_NS`, with `expires_at_ns` taken
   from the signed 52-byte encoding (the digest the signature covers), otherwise the request's
   outcome is a reject that leaves the account nonce unchanged;
2. `batch_time_ns` is non-decreasing across the batches of a window (already true of the header
   chain the window commits to);
3. for each forced entry the window covers, the verdict byte in the coverage chain is APPLIED only
   if the entry's request was applied, and INVALID otherwise. The contract trusts the proof for
   this, so the bond outcome is only as sound as the circuit.

Item 3 is new to the cryptographer's list alongside S2 in the Phase 4 report.

### Forced queue rules as built

| Rule | Where |
| :--- | :--- |
| Only WITHDRAW (1) or CANCEL (2) | `enqueueForced` reverts `BadForcedKind` |
| Exact bond in ETH | reverts `WrongBond` |
| At most 2 active (enqueued, not yet covered) entries per address | reverts `TooManyPending`; a covered entry frees its slot |
| Covered with verdict APPLIED | bond added to `refundable`, claimed with `claimRefund` |
| Covered with verdict INVALID | bond added to `forfeitedBonds`, event `ForcedBondForfeited` |
| Forfeited bonds | `sweepForfeited()`, callable by anyone, sends them to `feeReserve`, an address fixed at deployment (dg, 2026-12-02); refundable bonds are never touched |
| Not covered within `T_inc` | no window that skips it is accepted; anyone may activate Exit Mode, after which every pending bond is refundable (the operator failed, not the user) |
| Verdict bytes | length must equal `forcedProcessed`, values 0 or 1, and they enter the coverage hash, so the QC and proof sign them |

The coverage chain is now `head_i = keccak256(0x12 ‖ head_{i-1} ‖ digest ‖ verdict)`, the same in
`ff-settle` and the contract; the shared golden vector covers an INVALID entry.

An entry that a window covers after `T_inc` (possible only if nobody activated Exit Mode in time)
still refunds on APPLIED. dg's rule ties the refund to settlement within `T_inc`; in this design a
late settlement is the operator's failure, so withholding the user's bond would punish the wrong
party. dg confirmed this rule on 2026-12-02.

### Soak: 303 seconds, same seed, faults and window parameters as before

| | Telemetry step (format 1) | This step (format 2) |
| :--- | ---: | ---: |
| Requests committed | 3,928,274 | 5,014,047 |
| Committed requests that succeeded | 81.1% | 83.2% |
| Rejected: stale nonce / unknown order / post-only would cross | 8.8% / 3.5% / 4.9% | 9.3% / 3.4% / 2.5% |
| Client time-outs (gave up and resynced) | 677 | 62 |
| Client retries of the same bytes / requests answered DUPLICATE_COMMITTED | — | 187 / 126 |
| Receipts held by the gateway, peak / at the end | — | 103,222 / 95,307 |
| Unspent-set entries per replica at the end | not bounded by time | 4 |
| Proof windows certified / accepted | 197 / 197 | 251 / 250 |
| Checkpoint transfers | 42 | 42 |
| Resident memory at 30 s / 150 s / 300 s | 59 / 64 / 66 MiB | 97 / 95 / 104 MiB |
| Invariant violations | 0 of 12 | 0 of 12 |
| Wall time on the dev VM | 33.0 min | 36.8 min |

Time-outs fell from 677 to 62. A client that hears nothing now re-sends its last request once
(187 times in the run), and the gateway answered 126 requests, retries and identical re-sends
together, with the receipt of the committed original instead of dropping them. Before, each of
those cost the client a 2-second stall, which is also why more requests committed in the same
five minutes.

No request expired in the soak: clients sign a 5-second expiry and a request commits in well
under a second, so the expiry path is covered by the replica tests, not by this run.

Resident memory is higher than in the telemetry step and flat after the first 30 seconds (92 to
108 MiB). Part of it is the gateway cache, which holds every receipt until its request expires:
about 100,000 receipts at this load with a 5-second client expiry. The cache now stores only the
per-request fields and keeps the batch QC hash, commit time and window transaction once per batch
and per window (G-1). The same run with full cached receipts used 110 to 123 MiB; both runs end at
the same state root with identical counters, so the compact cache changes memory only. The rest of
the increase over the telemetry step is not separately measured; 28% more requests committed in
the same five minutes.

Totals: 152 Rust tests, 30 contract tests (the bond test now covers the sweep) and 6 TypeScript SDK tests, all passing. fmt, clippy
(no float arithmetic) and the guardrail lint are clean. Golden vectors regenerated:
`sdk/golden/vectors.json` (request encodings), `contracts/test/golden/settlement.json` (forced
coverage chain) and `sdk/golden/exit-path.json` (the workload now signs expiries, so the exit
tree it produces changed).

## Open items

| # | Item | Detail | Next step |
| :--- | :--- | :--- | :--- |
| G-1 | **Closed (follow-up, below).** Full receipts are kept for 10 seconds or 250,000 receipts; older duplicates are answered with the receipt id. | | |
| A9 | Circuit expiry and forced-verdict constraints | Specified above; enforced natively only. | With the step circuit. |
| H-2, T-1, T-2, P5-5, P5-6 | Earlier items | Unchanged. | As in the earlier reports. |

## Follow-up: G-1, gateway retention cap (2026-12-03)

The gateway now keeps the full receipt only for the first 10 seconds after commit, and for at most 250,000 receipts. After that it keeps a stub of the request digest, batch sequence and outcome until the batch's requests expire. A byte-identical retry that hits a stub is answered `DuplicateCommittedId` with the receipt id (the request digest), batch and outcome. The client still learns that its request committed, and how. Stubs need no per-request expiry index; they go a batch at a time once batch time passes the batch's latest expiry.

Measured with `cargo run --release -p ff-soak --example gateway_memory -- <expiry_s> <full|capped>`. It feeds the gateway about 16,700 receipts a second in 10 ms batches, the soak's commit rate, and reports peak resident memory above the starting point.

| Client expiry | Full cache | With the cap | Receipts answerable | Of those, full |
| :--- | ---: | ---: | ---: | ---: |
| 5 s (the soak's) | 22.8 MiB | 22.8 MiB | 83,667 | 83,667 |
| 60 s (the maximum) | 251.1 MiB | 157.4 MiB | 1,002,167 | 167,167 |

At the 60-second maximum the cap saves 94 MiB (37%) and every duplicate is still answered. At today's 5-second expiry nothing changes. A 30-second soak on main and on this branch gives identical reports: the same final state root, 496,949 committed requests, 14 duplicates answered, 6 client time-outs and a gateway peak of 99,908 receipts. Only wall time differs. The soak report gains `gateway_duplicates_by_id`.

Both limits are `Limits` fields. A lower full-retention time saves more memory at long expiries but answers more retries by id only. The memory figures are from the dev VM, not reference hardware.

Tests: `retention_cap_answers_older_duplicates_by_id` and `short_expiries_leave_no_bookkeeping`. 168 Rust tests pass (2 new). fmt, clippy (no new warnings) and the guardrail lint are clean.
