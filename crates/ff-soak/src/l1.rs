//! Modeled L1 bridge for the soak: deposits land on "L1" at the simulated time they are made,
//! and every replica's L1 node reports a deposit once `confirm_ns` has passed (the confirmation
//! depth). The deposit chain head after each deposit is kept, as `Bridge.depositIndexOf` lets the
//! verifier check a window's consumed head.
//!
//! The forced-inclusion queue of `SettlementVerifier` is modeled the same way: an entry is
//! queued at the simulated time the client enqueues it and reported once `confirm_ns` passed.

use ff_replica::bridge::{ForcedEntry, L1View};
use ff_settle::chains::{deposit_next, Deposit};
use ff_settle::eth::Address;
use std::sync::RwLock;

pub struct L1Bridge {
    confirm_ns: u64,
    /// (L1 time, deposit, chain head after it); deposit ids are 1-based positions.
    deposits: RwLock<Vec<(u64, Deposit, [u8; 32])>>,
    /// Forced-inclusion queue; indices are 1-based positions.
    forced: RwLock<Vec<ForcedEntry>>,
}

impl L1Bridge {
    pub fn new(confirm_ns: u64) -> Self {
        Self {
            confirm_ns,
            deposits: RwLock::new(Vec::new()),
            forced: RwLock::new(Vec::new()),
        }
    }

    /// Records a deposit made at `now_ns`; returns it with its id.
    pub fn deposit(
        &self,
        now_ns: u64,
        account: Address,
        token: Address,
        domain: u32,
        amount: u128,
    ) -> Deposit {
        self.push(now_ns, |id| Deposit {
            id,
            account,
            token,
            domain,
            amount,
            register: None,
        })
    }

    /// `register(handle, r, s)` from `account` at `now_ns`: a registration entry on the deposit
    /// chain, taking the next deposit id.
    pub fn register(&self, now_ns: u64, account: Address, handle: u32, sig: [u8; 64]) -> Deposit {
        self.push(now_ns, |id| Deposit::registration(id, account, handle, sig))
    }

    fn push(&self, now_ns: u64, make: impl FnOnce(u64) -> Deposit) -> Deposit {
        let mut v = self.deposits.write().expect("l1 lock");
        let head = v.last().map_or([0; 32], |x| x.2);
        let d = make(v.len() as u64 + 1);
        v.push((now_ns, d, deposit_next(&head, &d)));
        d
    }

    /// Deposit chain head after deposit `id` (the zero head for id 0).
    pub fn head_at(&self, id: u64) -> Option<[u8; 32]> {
        if id == 0 {
            return Some([0; 32]);
        }
        let v = self.deposits.read().expect("l1 lock");
        v.get(id as usize - 1).map(|x| x.2)
    }

    pub fn count(&self) -> u64 {
        self.deposits.read().expect("l1 lock").len() as u64
    }

    /// `enqueueForced(digest, kind)` at `now_ns`; returns the entry with its queue index.
    pub fn enqueue_forced(&self, now_ns: u64, digest: [u8; 32], kind: u8) -> ForcedEntry {
        let mut v = self.forced.write().expect("l1 lock");
        let e = ForcedEntry {
            index: v.len() as u64 + 1,
            digest,
            kind,
            queued_at_ns: now_ns,
        };
        v.push(e);
        e
    }

    /// Forced entry `index` regardless of confirmations (the verifier's own storage).
    pub fn forced_entry(&self, index: u64) -> Option<ForcedEntry> {
        let v = self.forced.read().expect("l1 lock");
        v.get(usize::try_from(index).ok()?.checked_sub(1)?).copied()
    }

    pub fn forced_count(&self) -> u64 {
        self.forced.read().expect("l1 lock").len() as u64
    }
}

impl L1View for L1Bridge {
    fn confirmed_deposit(&self, id: u64, at_ns: u64) -> Option<Deposit> {
        let v = self.deposits.read().expect("l1 lock");
        let (t, d, _) = v.get(usize::try_from(id).ok()?.checked_sub(1)?)?;
        (t.saturating_add(self.confirm_ns) <= at_ns).then_some(*d)
    }

    fn confirmed_forced(&self, index: u64, at_ns: u64) -> Option<ForcedEntry> {
        let e = self.forced_entry(index)?;
        (e.queued_at_ns.saturating_add(self.confirm_ns) <= at_ns).then_some(e)
    }
}
