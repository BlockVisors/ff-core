//! Modeled L1 bridge for the soak: deposits land on "L1" at the simulated time they are made,
//! and every replica's L1 node reports a deposit once `confirm_ns` has passed (the confirmation
//! depth). The deposit chain head after each deposit is kept, as `Bridge.depositIndexOf` lets the
//! verifier check a window's consumed head.

use ff_replica::bridge::L1View;
use ff_settle::chains::{deposit_next, Deposit};
use ff_settle::eth::Address;
use std::sync::RwLock;

pub struct L1Bridge {
    confirm_ns: u64,
    /// (L1 time, deposit, chain head after it); deposit ids are 1-based positions.
    deposits: RwLock<Vec<(u64, Deposit, [u8; 32])>>,
}

impl L1Bridge {
    pub fn new(confirm_ns: u64) -> Self {
        Self {
            confirm_ns,
            deposits: RwLock::new(Vec::new()),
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
        let mut v = self.deposits.write().expect("l1 lock");
        let head = v.last().map_or([0; 32], |x| x.2);
        let d = Deposit {
            id: v.len() as u64 + 1,
            account,
            token,
            domain,
            amount,
        };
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
}

impl L1View for L1Bridge {
    fn confirmed_deposit(&self, id: u64, at_ns: u64) -> Option<Deposit> {
        let v = self.deposits.read().expect("l1 lock");
        let (t, d, _) = v.get(usize::try_from(id).ok()?.checked_sub(1)?)?;
        (t.saturating_add(self.confirm_ns) <= at_ns).then_some(*d)
    }
}
