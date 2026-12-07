//! The 64-byte delta ring: results and before-images, reused as the undo journal.

use ff_types::DeltaRecord;

/// Result kinds (client-visible) use `DeltaKind` 0–4. Before-image kinds are internal.
pub mod kind {
    pub const REQUEST: u8 = 0;
    pub const FILL: u8 = 1;
    pub const REST: u8 = 2;
    pub const CANCEL: u8 = 3;
    pub const REJECT: u8 = 4;
    /// An L1 deposit credited to an account (bridge flow).
    pub const DEPOSIT: u8 = 5;
    /// A withdrawal debited from an account's available balance (bridge flow).
    pub const WITHDRAW: u8 = 6;
    /// A registration bound an L1 address to an account (bridge flow).
    pub const REGISTER: u8 = 7;
    pub const B_BALANCE: u8 = 16;
    pub const B_ACCOUNT: u8 = 17;
    pub const B_ORDER: u8 = 18;
    pub const B_LEVEL: u8 = 19;
    pub const B_FREE: u8 = 20;
    pub const B_IDMAP: u8 = 21;
    pub const B_MARKET: u8 = 22;
    /// Before-image of four 64-bit words of the bridge state; `target_slot` is the chunk.
    pub const B_BRIDGE: u8 = 23;
    /// Before-image of an unclaimed-deposit entry; `target_slot` is its index. `fill_price` 0
    /// means the entry did not exist (revert removes it).
    pub const B_UNCLAIMED: u8 = 24;
    /// A registration's binding of an address to the account `target_slot` (revert unbinds it).
    pub const B_BIND: u8 = 25;
    /// A config record's provisioning of the account `target_slot` (revert removes it).
    pub const B_PROVISION: u8 = 26;
    pub fn is_result(k: u8) -> bool {
        k <= REGISTER
    }
}

pub fn rec(kind: u8) -> DeltaRecord {
    DeltaRecord {
        seq_no: 0,
        kind,
        _pad0: [0; 7],
        target_slot: 0,
        prev_neighbor: 0,
        next_neighbor: 0,
        _pad1: 0,
        prior_remaining: 0,
        fill_qty: 0,
        fill_price: 0,
        account_handle: 0,
    }
}

/// Fixed-capacity ring. Logical positions grow forever; storage index = pos % capacity.
#[derive(Clone)]
pub struct Journal {
    ring: Vec<DeltaRecord>,
    commit_idx: u64,
    producer_idx: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct JournalFull;

impl Journal {
    pub fn new(capacity: usize) -> Self {
        Self {
            ring: vec![rec(0); capacity],
            commit_idx: 0,
            producer_idx: 0,
        }
    }
    pub fn commit_idx(&self) -> u64 {
        self.commit_idx
    }
    pub fn producer_idx(&self) -> u64 {
        self.producer_idx
    }
    pub fn free(&self) -> u64 {
        self.ring.len() as u64 - (self.producer_idx - self.commit_idx)
    }

    pub fn push(&mut self, mut r: DeltaRecord) -> Result<(), JournalFull> {
        if self.free() == 0 {
            return Err(JournalFull);
        }
        r.seq_no = self.producer_idx;
        let n = self.ring.len() as u64;
        self.ring[(self.producer_idx % n) as usize] = r;
        self.producer_idx += 1;
        Ok(())
    }

    pub fn get(&self, pos: u64) -> &DeltaRecord {
        assert!(pos >= self.commit_idx && pos < self.producer_idx);
        &self.ring[(pos % self.ring.len() as u64) as usize]
    }

    /// Records in [from, to), oldest first.
    pub fn range(&self, from: u64, to: u64) -> impl Iterator<Item = &DeltaRecord> {
        (from..to).map(move |p| self.get(p))
    }

    /// Pops the newest record (used by revert).
    pub fn pop(&mut self) -> Option<DeltaRecord> {
        if self.producer_idx == self.commit_idx {
            return None;
        }
        self.producer_idx -= 1;
        Some(*self.get_unchecked(self.producer_idx))
    }
    fn get_unchecked(&self, pos: u64) -> &DeltaRecord {
        &self.ring[(pos % self.ring.len() as u64) as usize]
    }

    /// QC reached: everything before `pos` is final and its space reusable.
    pub fn commit_to(&mut self, pos: u64) {
        assert!(pos >= self.commit_idx && pos <= self.producer_idx);
        self.commit_idx = pos;
    }

    pub fn capacity(&self) -> usize {
        self.ring.len()
    }

    /// Position-only copy for checkpoints. A fully committed journal holds no live records, so
    /// the ring (the bulk of an engine's memory) is dead weight in a snapshot. Returns `None`
    /// while speculative records are outstanding.
    pub fn detached(&self) -> Option<Self> {
        (self.commit_idx == self.producer_idx).then(|| Self {
            ring: Vec::new(),
            commit_idx: self.commit_idx,
            producer_idx: self.producer_idx,
        })
    }

    /// Re-allocates the ring of a detached journal. Positions carry over unchanged.
    /// A detached journal (no ring) whose committed position is `idx`: what a book image
    /// restores before [`Journal::reattached`].
    pub fn detached_at(idx: u64) -> Self {
        Self {
            ring: Vec::new(),
            commit_idx: idx,
            producer_idx: idx,
        }
    }

    pub fn reattached(&self, capacity: usize) -> Self {
        assert!(capacity > 0 && self.commit_idx == self.producer_idx);
        Self {
            ring: vec![rec(0); capacity],
            commit_idx: self.commit_idx,
            producer_idx: self.producer_idx,
        }
    }

    pub fn is_detached(&self) -> bool {
        self.ring.is_empty()
    }
}
