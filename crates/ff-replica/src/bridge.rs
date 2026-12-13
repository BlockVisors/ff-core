//! Bridge flows in the replica: L1 deposits enter the book through batches, withdrawals leave
//! it through `Withdraw` requests, and both advance the hash chains (C7) the proof windows report.
//!
//! * A leader takes the next deposits its L1 view reports as confirmed by the batch time and
//!   puts them in the batch body, in id order, continuing the book's deposit cursor.
//! * A follower refuses a proposal whose deposits do not continue the cursor or differ from what
//!   its own L1 view reports as confirmed by the batch time.
//! * Execution (leader, follower, catch-up replay and the settlement follower alike) applies the
//!   deposits first, then the requests, and advances the deposit and withdrawal chain heads in
//!   the book's bridge registers. A deposit from an address no account is bound to is held
//!   unclaimed under that address (it counts in the totals and has an exit leaf). A deposit of a
//!   token no asset is bound to still advances the deposit chain but enters no balance.
//! * A registration (`Bridge.register`, on the deposit chain with its own tag) binds its sender
//!   to the account it names when the tag proves that account's invite for that sender and
//!   neither is bound yet ([`Engine::register`]); deposits held at the address then move into the
//!   account. Any other registration advances the chain and changes nothing.
//!
//! Forced inclusion (Family 4): a client may queue the digest of a signed `Withdraw` (L1 kind 1)
//! or `Cancel` (L1 kind 2) request on L1 and hand the signed request (its preimage) to the
//! replicas. The verifier requires every window to cover the queue in FIFO order with a verdict
//! per entry, and opens Exit Mode once an uncovered entry is older than T_inc.
//!
//! * A leader puts the next confirmed queue entries in the batch body, in queue order. An entry
//!   goes in with its signed request when the leader holds it, or without one once
//!   [`FORCED_PREIMAGE_GRACE_NS`] has passed since it was queued.
//! * Execution applies forced entries after deposits and before ordinary requests. An entry is
//!   APPLIED when its request has the kind the queue entry names and the book carries it out
//!   (a withdrawal debited, an order cancelled); otherwise it is INVALID. An entry without a
//!   request is INVALID. A forced request is held to its expiry but not to the TTL bound,
//!   since the queue, not the client, decides when it runs.
//! * A follower refuses a proposal whose forced entries differ from its own L1 view, whose
//!   request does not hash to the queued digest, that leaves out a request the follower holds,
//!   whose verdicts differ from its own execution, or that leaves the next confirmed entry out
//!   past [`FORCED_DEADLINE_NS`].

use crate::memo::VerifyMemo;
use crate::msg::BatchBody;
use crate::replica::verdict_with;
use ff_book::{Engine, Outcome, Status};
use ff_settle::chains::{
    deposit_next, forced_next, withdrawal_next, Deposit, Withdrawal, FORCED_APPLIED, FORCED_INVALID,
};
use ff_wire::{Kind, SignedRequest};

/// Deposits a leader puts in one batch, at most.
pub const MAX_DEPOSITS_PER_BATCH: usize = 16;

/// Forced entries a leader puts in one batch, at most.
pub const MAX_FORCED_PER_BATCH: usize = 4;
/// How long after an entry is queued a leader waits for its signed request before including it
/// without one (verdict INVALID). Dev value; a deployment sets it well below T_inc.
pub const FORCED_PREIMAGE_GRACE_NS: u64 = 2_000_000_000;
/// A follower refuses a proposal that leaves the next confirmed forced entry out once it has
/// been queued this long. Must exceed [`FORCED_PREIMAGE_GRACE_NS`].
pub const FORCED_DEADLINE_NS: u64 = 4_000_000_000;

/// L1 kind codes of `SettlementVerifier.enqueueForced`.
pub const FORCED_KIND_WITHDRAW: u8 = 1;
pub const FORCED_KIND_CANCEL: u8 = 2;

/// One entry of the verifier's forced-inclusion queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForcedEntry {
    /// Queue position, from 1.
    pub index: u64,
    pub digest: [u8; 32],
    pub kind: u8,
    /// L1 time it was queued, in ns.
    pub queued_at_ns: u64,
}

/// A forced entry as a batch carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForcedItem {
    pub entry: ForcedEntry,
    /// The signed request whose digest was queued, if the leader held it.
    pub request: Option<SignedRequest>,
    /// FORCED_APPLIED or FORCED_INVALID, as execution decided; followers check it.
    pub verdict: u8,
}

/// A replica's view of the L1 bridge, from its own L1 node.
pub trait L1View: Send + Sync {
    /// Deposit `id` if this view has it with the confirmations the protocol requires by time
    /// `at_ns` (a batch time).
    fn confirmed_deposit(&self, id: u64, at_ns: u64) -> Option<Deposit>;
    /// Forced-queue entry `index` (from 1), with the confirmations the protocol requires by
    /// `at_ns`.
    fn confirmed_forced(&self, _index: u64, _at_ns: u64) -> Option<ForcedEntry> {
        None
    }
}

/// Executes a batch body against the book: deposits, then requests. Returns the requests'
/// outcomes. Deterministic in (book state, body, batch time).
pub fn execute_body(
    engine: &mut Engine,
    body: &BatchBody,
    batch_time_ns: u64,
    memo: Option<&VerifyMemo>,
) -> Vec<Outcome> {
    execute_body_with_verdicts(engine, body, batch_time_ns, memo).0
}

/// [`execute_body`], also returning the verdict execution reached for each forced entry (which a
/// leader writes into the body and a follower compares with the body's).
pub fn execute_body_with_verdicts(
    engine: &mut Engine,
    body: &BatchBody,
    batch_time_ns: u64,
    memo: Option<&VerifyMemo>,
) -> (Vec<Outcome>, Vec<u8>) {
    // Governed config first: an account provisioned here can register in the same batch.
    for c in &body.config {
        c.apply(engine);
    }
    let mut b = engine.bridge();
    let before = b;
    for d in &body.deposits {
        if let Some(r) = &d.register {
            // A refused registration changes nothing but the chain cursor.
            let _ = engine.register(d.account, r.handle, &r.sig);
            b.deposit_head = deposit_next(&b.deposit_head, d);
            b.deposits_consumed = d.id;
            continue;
        }
        // A deposit the book cannot credit to an account (no account bound to the address, or
        // the amount does not fit a balance) is held under the depositing address, so it still
        // counts in the totals and gets an exit leaf. Only a token no asset is bound to is
        // left out of the book.
        if let Some(asset) = engine.asset_of_token(&d.token, d.domain) {
            let credited = engine
                .account_of_address(&d.account)
                .is_some_and(|a| engine.deposit(a, asset, d.amount));
            if !credited {
                engine.hold_unclaimed(d.account, asset, d.amount);
            }
        }
        b.deposit_head = deposit_next(&b.deposit_head, d);
        b.deposits_consumed = d.id;
    }
    let mut verdicts = Vec::with_capacity(body.forced.len());
    for f in &body.forced {
        // Only a request of the kind the queue entry names reaches the book; anything else is
        // INVALID without touching it (the queue admits withdrawals and cancellations only).
        let v = match &f.request {
            Some(r) if r.req.digest() == f.entry.digest && kind_matches(f.entry.kind, r) => {
                let o = engine.apply(&r.req, forced_verdict(r, batch_time_ns));
                match o.status {
                    Status::Withdrawn => {
                        note_withdrawal(engine, r, &mut b);
                        FORCED_APPLIED
                    }
                    Status::Cancelled => FORCED_APPLIED,
                    _ => FORCED_INVALID,
                }
            }
            _ => FORCED_INVALID,
        };
        b.forced_head = forced_next(&b.forced_head, &f.entry.digest, v);
        b.forced_processed = f.entry.index;
        verdicts.push(v);
    }
    let outcomes: Vec<Outcome> = body
        .requests
        .iter()
        .zip(&body.skipped)
        .map(|(r, &skip)| {
            let o = engine.apply(&r.req, verdict_with(r, skip, batch_time_ns, memo));
            if o.status == Status::Withdrawn && r.req.kind == Kind::Withdraw {
                note_withdrawal(engine, r, &mut b);
            }
            o
        })
        .collect();
    if b != before {
        engine.set_bridge(b);
    }
    (outcomes, verdicts)
}

fn kind_matches(l1_kind: u8, r: &SignedRequest) -> bool {
    matches!(
        (l1_kind, r.req.kind),
        (FORCED_KIND_WITHDRAW, Kind::Withdraw) | (FORCED_KIND_CANCEL, Kind::Cancel)
    )
}

/// Extends the withdrawal chain with a withdrawal the engine just debited.
fn note_withdrawal(engine: &Engine, r: &SignedRequest, b: &mut ff_book::BridgeState) {
    b.withdrawal_head = withdrawal_next(&b.withdrawal_head, &withdrawal_of(engine, r));
    b.withdrawals += 1;
}

/// The L1 payout for a withdrawal request the engine debited.
fn withdrawal_of(engine: &Engine, r: &SignedRequest) -> Withdrawal {
    let asset = r.req.price_ticks as u8;
    let account = engine
        .settlement_address(r.req.trader_handle)
        .expect("the engine debits only bridged accounts");
    let (token, domain) = engine
        .token_of_asset(asset)
        .expect("the engine debits only bridged assets");
    Withdrawal {
        account,
        token,
        domain,
        amount: u128::from(r.req.qty),
    }
}

/// The withdrawals a committed batch debited, in withdrawal-chain order: forced ones first, then
/// the batch's requests. `engine` is the state after the batch, `outcomes` its requests' outcomes.
/// Folding them onto the chain head before the batch gives the head after it.
pub fn batch_withdrawals(
    engine: &Engine,
    body: &BatchBody,
    outcomes: &[Outcome],
) -> Vec<Withdrawal> {
    let forced = body.forced.iter().filter_map(|f| match &f.request {
        Some(r) if f.verdict == FORCED_APPLIED && r.req.kind == Kind::Withdraw => Some(r),
        _ => None,
    });
    let requests = body
        .requests
        .iter()
        .zip(outcomes)
        .filter(|(r, o)| o.status == Status::Withdrawn && r.req.kind == Kind::Withdraw)
        .map(|(r, _)| r);
    forced
        .chain(requests)
        .map(|r| withdrawal_of(engine, r))
        .collect()
}

/// The engine verdict for a forced request: its signature and its expiry, but not the TTL bound.
/// Always a full signature check (forced requests are rare and never in the verify memo).
fn forced_verdict(r: &SignedRequest, batch_time_ns: u64) -> ff_book::Verdict {
    if batch_time_ns > r.req.expires_at_ns {
        ff_book::Verdict::Expired
    } else if r.verify() {
        ff_book::Verdict::Valid
    } else {
        ff_book::Verdict::Invalid
    }
}

/// The deposits a leader proposes: the next ones after the book's cursor that `view` reports as
/// confirmed by `batch_time_ns`, up to [`MAX_DEPOSITS_PER_BATCH`].
pub fn next_deposits(engine: &Engine, view: &dyn L1View, batch_time_ns: u64) -> Vec<Deposit> {
    let mut out = Vec::new();
    let mut id = engine.bridge().deposits_consumed + 1;
    while out.len() < MAX_DEPOSITS_PER_BATCH {
        match view.confirmed_deposit(id, batch_time_ns) {
            Some(d) if d.id == id => out.push(d),
            _ => break,
        }
        id += 1;
    }
    out
}

/// A follower's check of a proposal's deposits.
pub fn deposits_valid(
    engine: &Engine,
    view: Option<&dyn L1View>,
    deposits: &[Deposit],
    batch_time_ns: u64,
) -> bool {
    if deposits.is_empty() {
        return true;
    }
    if deposits.len() > MAX_DEPOSITS_PER_BATCH {
        return false;
    }
    let Some(view) = view else {
        return false;
    };
    let first = engine.bridge().deposits_consumed + 1;
    deposits.iter().enumerate().all(|(i, d)| {
        d.id == first + i as u64 && view.confirmed_deposit(d.id, batch_time_ns).as_ref() == Some(d)
    })
}

/// The forced entries a leader proposes: the next confirmed queue entries after the book's
/// cursor, each with its signed request from `held`, or without one once the grace period has
/// passed. Stops at the first entry that is not ready, to keep FIFO order.
pub fn next_forced(
    engine: &Engine,
    view: &dyn L1View,
    held: &dyn Fn(&[u8; 32]) -> Option<SignedRequest>,
    batch_time_ns: u64,
) -> Vec<ForcedItem> {
    let mut out = Vec::new();
    let mut index = engine.bridge().forced_processed + 1;
    while out.len() < MAX_FORCED_PER_BATCH {
        let Some(e) = view.confirmed_forced(index, batch_time_ns) else {
            break;
        };
        if e.index != index {
            break;
        }
        let request = held(&e.digest);
        if request.is_none()
            && batch_time_ns < e.queued_at_ns.saturating_add(FORCED_PREIMAGE_GRACE_NS)
        {
            break;
        }
        out.push(ForcedItem {
            entry: e,
            request,
            verdict: FORCED_INVALID,
        });
        index += 1;
    }
    out
}

/// Whether a follower holding nothing of its own may still see a forced entry waiting: true when
/// the next entry after the cursor is confirmed by `at_ns`.
pub fn forced_waiting(engine: &Engine, view: &dyn L1View, at_ns: u64) -> bool {
    view.confirmed_forced(engine.bridge().forced_processed + 1, at_ns)
        .is_some()
}

/// A follower's check of a proposal's forced entries, before execution. `held` is the
/// follower's own store of signed forced requests.
pub fn forced_valid(
    engine: &Engine,
    view: Option<&dyn L1View>,
    held: &dyn Fn(&[u8; 32]) -> Option<SignedRequest>,
    forced: &[ForcedItem],
    batch_time_ns: u64,
) -> bool {
    if forced.len() > MAX_FORCED_PER_BATCH {
        return false;
    }
    let Some(view) = view else {
        return forced.is_empty();
    };
    let first = engine.bridge().forced_processed + 1;
    let entries_ok = forced.iter().enumerate().all(|(i, f)| {
        f.entry.index == first + i as u64
            && view.confirmed_forced(f.entry.index, batch_time_ns) == Some(f.entry)
            && match &f.request {
                Some(r) => r.req.digest() == f.entry.digest,
                None => {
                    batch_time_ns
                        >= f.entry
                            .queued_at_ns
                            .saturating_add(FORCED_PREIMAGE_GRACE_NS)
                        && held(&f.entry.digest).is_none()
                }
            }
    });
    if !entries_ok {
        return false;
    }
    // Censorship: a proposal with room left may not skip an entry that is past its deadline.
    if forced.len() < MAX_FORCED_PER_BATCH {
        if let Some(e) = view.confirmed_forced(first + forced.len() as u64, batch_time_ns) {
            if batch_time_ns >= e.queued_at_ns.saturating_add(FORCED_DEADLINE_NS) {
                return false;
            }
        }
    }
    true
}

/// Coverage hash (tag 0x12) of a window's forced entries, from zero, as the verifier computes it.
pub fn window_forced_covered<'a>(items: impl IntoIterator<Item = &'a ForcedItem>) -> [u8; 32] {
    items
        .into_iter()
        .fold([0; 32], |h, f| forced_next(&h, &f.entry.digest, f.verdict))
}
