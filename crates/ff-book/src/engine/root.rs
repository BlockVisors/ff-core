//! The state root (`ff-book-state/v3`), kept up to date incrementally.
//!
//! Every table of the book is a Merkle tree: accounts, order slots, price levels (all markets,
//! both sides, in order), held deposits, provisioning records and registrations. A write marks
//! the leaves it touches; [`Engine::state_root`] rehashes only those leaves and their paths, so
//! a commit costs O(changes × log size) instead of O(book). The root then hashes the six tree
//! roots, each with its leaf count, and the small scalar state (free-list head, fee account,
//! market settings and reference prices, bridge registers, bridged assets).
//!
//! What is covered: everything the book holds except the id map and the price-level bitmaps,
//! which are functions of the live orders, and `l1_accounts`, the inverse of the settlement
//! addresses held in the account leaves. A book image is refused unless those match
//! ([`Engine::decode_image`]).
//!
//! Marking is driven by the journal: every journaled write logs a record naming its target
//! before it writes, and a revert pops those records, so both mark from the record. Writes
//! outside the journal (genesis configuration, images) rebuild every tree.

use super::*;
use std::sync::Mutex;

const EMPTY: [u8; 32] = [0; 32];

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1u8])
        .chain_update(l)
        .chain_update(r)
        .finalize()
        .into()
}

/// A Merkle tree over `n` leaves (padded with [`EMPTY`] to a power of two), heap layout.
#[derive(Clone, Default)]
struct Tree {
    cap: usize,
    n: usize,
    nodes: Vec<[u8; 32]>,
    dirty: Vec<usize>,
    built: bool,
}

impl Tree {
    fn mark(&mut self, i: usize) {
        if self.built && i < self.cap {
            self.dirty.push(i);
        }
    }

    fn root(&mut self, n: usize, leaf: impl Fn(usize) -> [u8; 32]) -> [u8; 32] {
        let cap = n.next_power_of_two().max(1);
        if !self.built || cap != self.cap {
            self.cap = cap;
            self.nodes = vec![EMPTY; 2 * cap];
            for i in 0..n {
                self.nodes[cap + i] = leaf(i);
            }
            for k in (1..cap).rev() {
                self.nodes[k] = node(&self.nodes[2 * k], &self.nodes[2 * k + 1]);
            }
            self.n = n;
            self.dirty.clear();
            self.built = true;
        } else {
            // Leaves that came or went since the last root.
            for i in self.n.min(n)..self.n.max(n) {
                self.dirty.push(i);
            }
            self.n = n;
            let mut at: Vec<usize> = std::mem::take(&mut self.dirty);
            at.sort_unstable();
            at.dedup();
            for &i in &at {
                self.nodes[cap + i] = if i < n { leaf(i) } else { EMPTY };
            }
            let mut level: Vec<usize> = at.into_iter().map(|i| (cap + i) / 2).collect();
            level.dedup();
            while level.first().is_some_and(|k| *k >= 1) {
                for &k in &level {
                    self.nodes[k] = node(&self.nodes[2 * k], &self.nodes[2 * k + 1]);
                }
                if level == [1] {
                    break;
                }
                level = level.into_iter().map(|k| k / 2).collect();
                level.dedup();
            }
        }
        Sha256::new()
            .chain_update((n as u64).to_be_bytes())
            .chain_update(self.nodes[1])
            .finalize()
            .into()
    }
}

#[derive(Clone, Default)]
pub(super) struct RootCache {
    accounts: Tree,
    slab: Tree,
    levels: Tree,
    unclaimed: Tree,
    provisioned: Tree,
    registered: Tree,
}

/// The cache, shareable behind `&Engine`. Cloning an engine clones its cache.
#[derive(Default)]
pub(super) struct RootCell(Mutex<RootCache>);

impl Clone for RootCell {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.0.lock().expect("not poisoned").clone()))
    }
}

fn leaf(tag: &[u8], i: usize) -> Sha256 {
    Sha256::new()
        .chain_update([0u8])
        .chain_update(tag)
        .chain_update((i as u64).to_be_bytes())
}

impl Engine {
    /// Level `li` of `side` in market `m`, as an index into the levels tree.
    fn level_index(&self, m: usize, side: usize, li: usize) -> usize {
        let before: usize = self.markets[..m]
            .iter()
            .map(|x| 2 * x.cfg.window as usize)
            .sum();
        before + side * self.markets[m].cfg.window as usize + li
    }

    /// Marks what a journal record's write touches (on write and on revert).
    pub(super) fn mark_record(&mut self, r: &DeltaRecord) {
        let level = (r.kind == kind::B_LEVEL).then(|| {
            self.level_index(
                r.target_slot as usize,
                (r.prev_neighbor >> 31) as usize,
                (r.prev_neighbor & 0x7fff_ffff) as usize,
            )
        });
        let c = self.roots.0.get_mut().expect("not poisoned");
        let t = r.target_slot as usize;
        match r.kind {
            kind::B_BALANCE | kind::B_ACCOUNT | kind::B_PROVISION | kind::B_BIND => {
                c.accounts.mark(t)
            }
            kind::B_ORDER => c.slab.mark(t),
            kind::B_LEVEL => c.levels.mark(level.expect("level record")),
            kind::B_UNCLAIMED => c.unclaimed.mark(t),
            // Free-list head, reference prices and bridge registers are hashed directly; the
            // id map is not hashed; provisioning and registration lists only grow or shrink.
            _ => {}
        }
    }

    /// Writes outside the journal: rebuild every tree at the next root.
    pub(super) fn mark_all(&mut self) {
        *self.roots.0.get_mut().expect("not poisoned") = RootCache::default();
    }

    /// Canonical state root, for checkpoints and divergence checks. Incremental: see
    /// [`root`](self).
    pub fn state_root(&self) -> [u8; 32] {
        let mut c = self.roots.0.lock().expect("not poisoned");
        self.root_with(&mut c)
    }

    /// The same root, rebuilt from nothing (for tests and audits).
    pub fn state_root_full(&self) -> [u8; 32] {
        self.root_with(&mut RootCache::default())
    }

    fn root_with(&self, c: &mut RootCache) -> [u8; 32] {
        let accounts = c.accounts.root(self.accounts.len(), |i| {
            let a = &self.accounts[i];
            let mut h = leaf(b"account", i);
            h.update([u8::from(a.exists), u8::from(a.killed)]);
            h.update(a.nonce.to_be_bytes());
            h.update(a.open_orders.to_be_bytes());
            for (av, lk) in a.bal {
                h.update(av.to_be_bytes());
                h.update(lk.to_be_bytes());
            }
            h.update(a.limits.max_order_qty.to_be_bytes());
            h.update(a.limits.max_notional.to_be_bytes());
            h.update(a.limits.max_open_orders.to_be_bytes());
            match self.l1_address.get(&(i as u32)) {
                None => h.update([0]),
                Some(addr) => {
                    h.update([1]);
                    h.update(addr);
                }
            }
            match self.invites.get(&(i as u32)) {
                None => h.update([0]),
                Some(k) => {
                    h.update([1]);
                    h.update(k);
                }
            }
            h.finalize().into()
        });
        let slab = c.slab.root(self.slab.len(), |i| {
            let o = &self.slab[i];
            let mut h = leaf(b"slot", i);
            if o.live {
                h.update([1, o.side]);
                h.update(o.account.to_be_bytes());
                h.update(o.market.to_be_bytes());
                h.update(o.price.to_be_bytes());
                h.update(o.remaining.to_be_bytes());
                h.update(o.client_ref.to_be_bytes());
                h.update(o.prev.to_be_bytes());
            } else {
                // A dead slot is its free-list link: the leaves fix the free list's order.
                h.update([0]);
            }
            h.update(o.next.to_be_bytes());
            h.finalize().into()
        });
        let flat: Vec<&Level> = self
            .markets
            .iter()
            .flat_map(|m| m.levels.iter().flatten())
            .collect();
        let levels = c.levels.root(flat.len(), |i| {
            let l = flat[i];
            if l.qty == 0 {
                return EMPTY;
            }
            let mut h = leaf(b"level", i);
            h.update(l.head.to_be_bytes());
            h.update(l.tail.to_be_bytes());
            h.update(l.qty.to_be_bytes());
            h.finalize().into()
        });
        let unclaimed = c.unclaimed.root(self.unclaimed.len(), |i| {
            let (addr, asset, amount) = &self.unclaimed[i];
            let mut h = leaf(b"unclaimed", i);
            h.update(addr);
            h.update([*asset]);
            h.update(amount.to_be_bytes());
            h.finalize().into()
        });
        let provisioned = c.provisioned.root(self.provisioned.len(), |i| {
            let p = &self.provisioned[i];
            let mut h = leaf(b"provisioned", i);
            h.update(p.proposal_id.to_be_bytes());
            h.update(p.account.to_be_bytes());
            h.update(p.limits.max_order_qty.to_be_bytes());
            h.update(p.limits.max_notional.to_be_bytes());
            h.update(p.limits.max_open_orders.to_be_bytes());
            h.update(p.invite_key);
            h.update([p.refused.map_or(0, |w| w as u8 + 1)]);
            h.finalize().into()
        });
        let registered = c.registered.root(self.registered.len(), |i| {
            let (a, addr) = &self.registered[i];
            let mut h = leaf(b"registered", i);
            h.update(a.to_be_bytes());
            h.update(addr);
            h.finalize().into()
        });

        let mut h = Sha256::new();
        h.update(b"ff-book-state/v3");
        for t in [accounts, slab, levels, unclaimed, provisioned, registered] {
            h.update(t);
        }
        h.update(self.free_head.to_be_bytes());
        h.update(self.fee_account.to_be_bytes());
        h.update((self.markets.len() as u64).to_be_bytes());
        for m in &self.markets {
            let c = &m.cfg;
            h.update([c.base, c.quote, u8::from(c.open)]);
            h.update(c.window_lo.to_be_bytes());
            h.update(c.window.to_be_bytes());
            h.update(c.band_ticks.to_be_bytes());
            h.update(c.maker_bps.to_be_bytes());
            h.update(c.taker_bps.to_be_bytes());
            h.update(m.ref_price.to_be_bytes());
        }
        for w in self.bridge.words() {
            h.update(w.to_be_bytes());
        }
        for x in &self.l1_assets {
            match x {
                None => h.update([0]),
                Some((token, domain)) => {
                    h.update([1]);
                    h.update(token);
                    h.update(domain.to_be_bytes());
                }
            }
        }
        h.finalize().into()
    }
}
