//! Accounts + orders trees, totals and params, updated by committed transitions.
//! Transition set matches the step circuit (Arch §6.9): DEPOSIT, WITHDRAW, PLACE, CANCEL, FILL,
//! TRANSFER, NOOP. Every transition is validated in full before any write (all-or-nothing).
//!
//! Phase 0 simplification: FILL models a resting SELL order (maker locks base) hit by a taker who
//! pays quote from available balance. The buy-side mirror lands with the Phase 1 state machine.

use crate::hasher::TreeHasher;
use crate::smt::{Smt, UpdateWitness, EMPTY_LEAF};
use std::collections::BTreeMap;

pub type Asset = u8;
pub type AccountId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Order {
    pub account: AccountId,
    pub base: Asset,
    pub quote: Asset,
    pub price: u64,
    pub qty: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition {
    Deposit {
        account: AccountId,
        asset: Asset,
        amount: u64,
    },
    Withdraw {
        account: AccountId,
        asset: Asset,
        amount: u64,
        nonce: u64,
    },
    Transfer {
        from: AccountId,
        to: AccountId,
        asset: Asset,
        amount: u64,
        nonce: u64,
    },
    Place {
        order_id: u64,
        order: Order,
        nonce: u64,
    },
    Cancel {
        order_id: u64,
        nonce: u64,
    },
    Fill {
        order_id: u64,
        taker: AccountId,
        qty: u64,
    },
    Noop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionError {
    Insufficient,
    BadNonce,
    OrderExists,
    NoOrder,
    Overflow,
    KeyRange,
    SelfTrade,
    ZeroAmount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionWitness {
    pub transition: Transition,
    pub sigma_before: [u8; 32],
    pub sigma_after: [u8; 32],
    pub account_updates: Vec<UpdateWitness>,
    pub order_updates: Vec<UpdateWitness>,
    pub totals_hash_after: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Accumulator<H: TreeHasher> {
    accounts: Smt<H>,
    orders: Smt<H>,
    balances: BTreeMap<(AccountId, Asset), (u64, u64)>, // (available, locked)
    headers: BTreeMap<AccountId, (u64, [u8; 32])>,      // (nonce, key hash)
    book: BTreeMap<u64, Order>,
    totals: BTreeMap<Asset, u128>,
    params_hash: [u8; 32],
}

pub const SLOT_BITS: u32 = 8;

pub fn header_key(a: AccountId) -> u64 {
    (a as u64) << SLOT_BITS
}
pub fn balance_key(a: AccountId, asset: Asset) -> Option<u64> {
    (asset < u8::MAX).then(|| ((a as u64) << SLOT_BITS) | (asset as u64 + 1))
}

pub fn encode_header(nonce: u64, key_hash: &[u8; 32]) -> Vec<u8> {
    let mut v = nonce.to_be_bytes().to_vec();
    v.extend_from_slice(key_hash);
    v
}
pub fn encode_balance(avail: u64, locked: u64) -> Vec<u8> {
    let mut v = avail.to_be_bytes().to_vec();
    v.extend_from_slice(&locked.to_be_bytes());
    v
}
pub fn encode_order(o: &Order) -> Vec<u8> {
    let mut v = o.account.to_be_bytes().to_vec();
    v.extend_from_slice(&[o.base, o.quote]);
    v.extend_from_slice(&o.price.to_be_bytes());
    v.extend_from_slice(&o.qty.to_be_bytes());
    v
}

impl<H: TreeHasher> Accumulator<H> {
    pub fn new(h: H, accounts_depth: u32, orders_depth: u32, params_hash: [u8; 32]) -> Self {
        Self {
            accounts: Smt::new(h.clone(), accounts_depth),
            orders: Smt::new(h, orders_depth),
            balances: BTreeMap::new(),
            headers: BTreeMap::new(),
            book: BTreeMap::new(),
            totals: BTreeMap::new(),
            params_hash,
        }
    }

    pub fn accounts_root(&self) -> [u8; 32] {
        self.accounts.root()
    }
    pub fn orders_root(&self) -> [u8; 32] {
        self.orders.root()
    }
    pub fn balance(&self, a: AccountId, asset: Asset) -> (u64, u64) {
        *self.balances.get(&(a, asset)).unwrap_or(&(0, 0))
    }
    pub fn nonce(&self, a: AccountId) -> u64 {
        self.headers.get(&a).map_or(0, |h| h.0)
    }
    pub fn totals(&self) -> &BTreeMap<Asset, u128> {
        &self.totals
    }
    pub fn params_hash(&self) -> [u8; 32] {
        self.params_hash
    }
    pub fn balances(&self) -> &BTreeMap<(AccountId, Asset), (u64, u64)> {
        &self.balances
    }
    pub fn headers(&self) -> &BTreeMap<AccountId, (u64, [u8; 32])> {
        &self.headers
    }
    pub fn book(&self) -> &BTreeMap<u64, Order> {
        &self.book
    }
    pub fn hasher(&self) -> &H {
        self.accounts.hasher()
    }

    pub fn totals_hash(&self) -> [u8; 32] {
        totals_hash(self.hasher(), &self.totals)
    }

    pub fn sigma(&self) -> [u8; 32] {
        sigma(
            self.hasher(),
            &self.accounts_root(),
            &self.orders_root(),
            &self.totals_hash(),
            &self.params_hash,
        )
    }

    pub fn register_key(&mut self, a: AccountId, key_hash: [u8; 32]) -> UpdateWitness {
        let nonce = self.nonce(a);
        self.headers.insert(a, (nonce, key_hash));
        let leaf = self.hasher().leaf(&encode_header(nonce, &key_hash));
        self.accounts.update(header_key(a), leaf)
    }

    pub fn apply(&mut self, t: Transition) -> Result<TransitionWitness, TransitionError> {
        let sigma_before = self.sigma();
        // Phase 1: compute every new value without writing.
        let mut bal: BTreeMap<(AccountId, Asset), (u64, u64)> = BTreeMap::new();
        let mut hdr: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut ord: Option<(u64, Option<Order>)> = None;
        let mut tot: BTreeMap<Asset, u128> = BTreeMap::new();
        let get =
            |s: &Self, b: &BTreeMap<(AccountId, Asset), (u64, u64)>, k: (AccountId, Asset)| {
                *b.get(&k).unwrap_or(&s.balance(k.0, k.1))
            };
        let check_nonce = |s: &Self, a: AccountId, n: u64| {
            if s.nonce(a) == n {
                n.checked_add(1).ok_or(TransitionError::Overflow)
            } else {
                Err(TransitionError::BadNonce)
            }
        };
        use TransitionError as E;
        match t {
            Transition::Noop => {}
            Transition::Deposit {
                account,
                asset,
                amount,
            } => {
                if amount == 0 {
                    return Err(E::ZeroAmount);
                }
                balance_key(account, asset).ok_or(E::KeyRange)?;
                let (av, lk) = self.balance(account, asset);
                bal.insert(
                    (account, asset),
                    (av.checked_add(amount).ok_or(E::Overflow)?, lk),
                );
                tot.insert(
                    asset,
                    self.totals.get(&asset).copied().unwrap_or(0) + amount as u128,
                );
            }
            Transition::Withdraw {
                account,
                asset,
                amount,
                nonce,
            } => {
                if amount == 0 {
                    return Err(E::ZeroAmount);
                }
                hdr.insert(account, check_nonce(self, account, nonce)?);
                let (av, lk) = self.balance(account, asset);
                bal.insert(
                    (account, asset),
                    (av.checked_sub(amount).ok_or(E::Insufficient)?, lk),
                );
                tot.insert(
                    asset,
                    self.totals.get(&asset).copied().unwrap_or(0) - amount as u128,
                );
            }
            Transition::Transfer {
                from,
                to,
                asset,
                amount,
                nonce,
            } => {
                if amount == 0 {
                    return Err(E::ZeroAmount);
                }
                if from == to {
                    return Err(E::SelfTrade);
                }
                balance_key(to, asset).ok_or(E::KeyRange)?;
                hdr.insert(from, check_nonce(self, from, nonce)?);
                let (fa, fl) = self.balance(from, asset);
                let (ta, tl) = self.balance(to, asset);
                bal.insert(
                    (from, asset),
                    (fa.checked_sub(amount).ok_or(E::Insufficient)?, fl),
                );
                bal.insert(
                    (to, asset),
                    (ta.checked_add(amount).ok_or(E::Overflow)?, tl),
                );
            }
            Transition::Place {
                order_id,
                order,
                nonce,
            } => {
                if order.qty == 0 || order.price == 0 {
                    return Err(E::ZeroAmount);
                }
                if self.book.contains_key(&order_id) {
                    return Err(E::OrderExists);
                }
                if self.orders.depth() < 64 && order_id >= 1u64 << self.orders.depth() {
                    return Err(E::KeyRange);
                }
                hdr.insert(order.account, check_nonce(self, order.account, nonce)?);
                let (av, lk) = self.balance(order.account, order.base);
                bal.insert(
                    (order.account, order.base),
                    (
                        av.checked_sub(order.qty).ok_or(E::Insufficient)?,
                        lk.checked_add(order.qty).ok_or(E::Overflow)?,
                    ),
                );
                ord = Some((order_id, Some(order)));
            }
            Transition::Cancel { order_id, nonce } => {
                let o = *self.book.get(&order_id).ok_or(E::NoOrder)?;
                hdr.insert(o.account, check_nonce(self, o.account, nonce)?);
                let (av, lk) = self.balance(o.account, o.base);
                bal.insert(
                    (o.account, o.base),
                    (
                        av.checked_add(o.qty).ok_or(E::Overflow)?,
                        lk.checked_sub(o.qty).ok_or(E::Insufficient)?,
                    ),
                );
                ord = Some((order_id, None));
            }
            Transition::Fill {
                order_id,
                taker,
                qty,
            } => {
                if qty == 0 {
                    return Err(E::ZeroAmount);
                }
                let o = *self.book.get(&order_id).ok_or(E::NoOrder)?;
                if o.account == taker {
                    return Err(E::SelfTrade);
                }
                if qty > o.qty {
                    return Err(E::Insufficient);
                }
                balance_key(taker, o.base).ok_or(E::KeyRange)?;
                let notional = (qty as u128 * o.price as u128)
                    .try_into()
                    .map_err(|_| E::Overflow)?;
                let k_mb = (o.account, o.base);
                let k_mq = (o.account, o.quote);
                let k_tb = (taker, o.base);
                let k_tq = (taker, o.quote);
                let (tqa, tql) = get(self, &bal, k_tq);
                bal.insert(
                    k_tq,
                    (u64::checked_sub(tqa, notional).ok_or(E::Insufficient)?, tql),
                );
                let (mqa, mql) = get(self, &bal, k_mq);
                bal.insert(
                    k_mq,
                    (u64::checked_add(mqa, notional).ok_or(E::Overflow)?, mql),
                );
                let (mba, mbl) = get(self, &bal, k_mb);
                bal.insert(k_mb, (mba, mbl.checked_sub(qty).ok_or(E::Insufficient)?));
                let (tba, tbl) = get(self, &bal, k_tb);
                bal.insert(k_tb, (tba.checked_add(qty).ok_or(E::Overflow)?, tbl));
                let rem = o.qty - qty;
                ord = Some((order_id, (rem > 0).then_some(Order { qty: rem, ..o })));
            }
        }
        // Phase 2: write, in a fixed order (headers, balances by key, order), recording witnesses.
        let h = self.hasher().clone();
        let mut account_updates = Vec::new();
        for (a, n) in hdr {
            let kh = self.headers.get(&a).map_or([0u8; 32], |x| x.1);
            self.headers.insert(a, (n, kh));
            account_updates.push(
                self.accounts
                    .update(header_key(a), h.leaf(&encode_header(n, &kh))),
            );
        }
        for ((a, asset), (av, lk)) in bal {
            let key = balance_key(a, asset).ok_or(E::KeyRange)?;
            let leaf = if av == 0 && lk == 0 {
                EMPTY_LEAF
            } else {
                h.leaf(&encode_balance(av, lk))
            };
            if av == 0 && lk == 0 {
                self.balances.remove(&(a, asset));
            } else {
                self.balances.insert((a, asset), (av, lk));
            }
            account_updates.push(self.accounts.update(key, leaf));
        }
        let mut order_updates = Vec::new();
        if let Some((id, o)) = ord {
            let leaf = match &o {
                Some(o) => h.leaf(&encode_order(o)),
                None => EMPTY_LEAF,
            };
            match o {
                Some(o) => {
                    self.book.insert(id, o);
                }
                None => {
                    self.book.remove(&id);
                }
            }
            order_updates.push(self.orders.update(id, leaf));
        }
        for (asset, v) in tot {
            if v == 0 {
                self.totals.remove(&asset);
            } else {
                self.totals.insert(asset, v);
            }
        }
        Ok(TransitionWitness {
            transition: t,
            sigma_before,
            sigma_after: self.sigma(),
            account_updates,
            order_updates,
            totals_hash_after: self.totals_hash(),
        })
    }
}

pub fn totals_hash<H: TreeHasher>(h: &H, totals: &BTreeMap<Asset, u128>) -> [u8; 32] {
    let mut v = Vec::with_capacity(totals.len() * 17);
    for (a, t) in totals {
        v.push(*a);
        v.extend_from_slice(&t.to_be_bytes());
    }
    h.leaf(&v)
}

pub fn sigma<H: TreeHasher>(
    h: &H,
    accounts: &[u8; 32],
    orders: &[u8; 32],
    totals: &[u8; 32],
    params: &[u8; 32],
) -> [u8; 32] {
    let id = h.leaf(H::ID);
    h.node(
        &h.node(&h.node(&id, accounts), orders),
        &h.node(totals, params),
    )
}
