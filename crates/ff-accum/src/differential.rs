//! Native-vs-circuit differential harness (Phase 0 gate: 0% root divergence).
//!
//! A [`RootModel`] consumes the same witness stream the step circuit will and computes roots its
//! own way. Two models exist now:
//! * [`WitnessReplay`]: re-derives every root purely from (old leaf, siblings) and (new leaf,
//!   siblings), checking membership of the old leaf against its running root first. This is the
//!   tree-update constraint (C3) the circuit enforces.
//! * [`rebuild_roots`]: rebuilds both trees from scratch out of the native value maps.
//!
//! When the circuit exists (Phase 4, after A9), it plugs in as a third model behind the same
//! trait and the same long-replay test runs against it unchanged.

use crate::hasher::TreeHasher;
use crate::smt::{root_from_path, Smt, EMPTY_LEAF};
use crate::state::{
    balance_key, encode_balance, encode_header, encode_order, header_key, sigma, Accumulator,
    TransitionWitness,
};

pub trait RootModel {
    /// Returns the model's (accounts_root, orders_root, sigma) after the transition, or an error
    /// string if the witness is internally inconsistent.
    fn step(&mut self, w: &TransitionWitness) -> Result<([u8; 32], [u8; 32], [u8; 32]), String>;
}

pub struct WitnessReplay<H: TreeHasher> {
    h: H,
    accounts: [u8; 32],
    orders: [u8; 32],
    params: [u8; 32],
}

impl<H: TreeHasher> WitnessReplay<H> {
    pub fn new(h: H, accounts_root: [u8; 32], orders_root: [u8; 32], params: [u8; 32]) -> Self {
        Self {
            h,
            accounts: accounts_root,
            orders: orders_root,
            params,
        }
    }
}

impl<H: TreeHasher> RootModel for WitnessReplay<H> {
    fn step(&mut self, w: &TransitionWitness) -> Result<([u8; 32], [u8; 32], [u8; 32]), String> {
        for (root, ups, name) in [
            (&mut self.accounts, &w.account_updates, "accounts"),
            (&mut self.orders, &w.order_updates, "orders"),
        ] {
            for u in ups {
                if root_from_path(&self.h, u.key, &u.old_leaf, &u.siblings) != *root {
                    return Err(format!(
                        "{name}: old leaf at key {} not a member of the running root",
                        u.key
                    ));
                }
                *root = root_from_path(&self.h, u.key, &u.new_leaf, &u.siblings);
            }
        }
        Ok((
            self.accounts,
            self.orders,
            sigma(
                &self.h,
                &self.accounts,
                &self.orders,
                &w.totals_hash_after,
                &self.params,
            ),
        ))
    }
}

/// Full rebuild from native values, independent of the incremental node cache.
pub fn rebuild_roots<H: TreeHasher>(
    acc: &Accumulator<H>,
    accounts_depth: u32,
    orders_depth: u32,
) -> ([u8; 32], [u8; 32]) {
    let h = acc.hasher().clone();
    let mut a = Smt::new(h.clone(), accounts_depth);
    for (id, (n, kh)) in acc.headers() {
        a.update(header_key(*id), h.leaf(&encode_header(*n, kh)));
    }
    for ((id, asset), (av, lk)) in acc.balances() {
        let leaf = if *av == 0 && *lk == 0 {
            EMPTY_LEAF
        } else {
            h.leaf(&encode_balance(*av, *lk))
        };
        a.update(balance_key(*id, *asset).expect("valid asset"), leaf);
    }
    let mut o = Smt::new(h.clone(), orders_depth);
    for (id, ord) in acc.book() {
        o.update(*id, h.leaf(&encode_order(ord)));
    }
    (a.root(), o.root())
}
