//! Bridge flows in the replica: L1 deposits enter the book through batches, withdrawals leave
//! it through `Withdraw` requests, and both advance the hash chains (C7) the proof windows report.
//!
//! * A leader takes the next deposits its L1 view reports as confirmed by the batch time and
//!   puts them in the batch body, in id order, continuing the book's deposit cursor.
//! * A follower refuses a proposal whose deposits do not continue the cursor or differ from what
//!   its own L1 view reports as confirmed by the batch time.
//! * Execution (leader, follower, catch-up replay and the settlement follower alike) applies the
//!   deposits first, then the requests, and advances the deposit and withdrawal chain heads in
//!   the book's bridge registers. A deposit from an address no account is bound to, or of a
//!   token no asset is bound to, still advances the deposit chain (L1 holds the funds) but
//!   credits nobody.

use crate::memo::VerifyMemo;
use crate::msg::BatchBody;
use crate::replica::verdict_with;
use ff_book::{Engine, Outcome, Status};
use ff_settle::chains::{deposit_next, withdrawal_next, Deposit, Withdrawal};
use ff_wire::Kind;

/// Deposits a leader puts in one batch, at most.
pub const MAX_DEPOSITS_PER_BATCH: usize = 16;

/// A replica's view of the L1 bridge, from its own L1 node.
pub trait L1View: Send + Sync {
    /// Deposit `id` if this view has it with the confirmations the protocol requires by time
    /// `at_ns` (a batch time).
    fn confirmed_deposit(&self, id: u64, at_ns: u64) -> Option<Deposit>;
}

/// Executes a batch body against the book: deposits, then requests. Returns the requests'
/// outcomes. Deterministic in (book state, body, batch time).
pub fn execute_body(
    engine: &mut Engine,
    body: &BatchBody,
    batch_time_ns: u64,
    memo: Option<&VerifyMemo>,
) -> Vec<Outcome> {
    let mut b = engine.bridge();
    let before = b;
    for d in &body.deposits {
        if let (Some(a), Some(asset)) = (
            engine.account_of_address(&d.account),
            engine.asset_of_token(&d.token, d.domain),
        ) {
            engine.deposit(a, asset, d.amount);
        }
        b.deposit_head = deposit_next(&b.deposit_head, d);
        b.deposits_consumed = d.id;
    }
    let outcomes: Vec<Outcome> = body
        .requests
        .iter()
        .zip(&body.skipped)
        .map(|(r, &skip)| {
            let o = engine.apply(&r.req, verdict_with(r, skip, batch_time_ns, memo));
            if o.status == Status::Withdrawn && r.req.kind == Kind::Withdraw {
                let asset = r.req.price_ticks as u8;
                let account = engine
                    .settlement_address(r.req.trader_handle)
                    .expect("the engine debits only bridged accounts");
                let (token, domain) = engine
                    .token_of_asset(asset)
                    .expect("the engine debits only bridged assets");
                b.withdrawal_head = withdrawal_next(
                    &b.withdrawal_head,
                    &Withdrawal {
                        account,
                        token,
                        domain,
                        amount: u128::from(r.req.qty),
                    },
                );
                b.withdrawals += 1;
            }
            o
        })
        .collect();
    if b != before {
        engine.set_bridge(b);
    }
    outcomes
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
