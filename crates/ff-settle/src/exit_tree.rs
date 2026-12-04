//! Exit tree (mirrors `ExitMerkle.sol`): one leaf per (account, token, domain) with available and
//! locked balances; keccak256, leaf tag 0x00, sorted-pair nodes tag 0x01, odd node promoted.
//! The root is a public input of every proof window. In Exit Mode a client proves membership
//! under the frozen root with the path it cached at its last GLOBALLY_FINAL snapshot.
//!
//! Exit nullifier: keccak256("ff-exit-nullifier/v1" ‖ account ‖ token ‖ domain ‖ exit_epoch).
//! The verifier recomputes it, so one leaf can be claimed once per epoch. The circuit must emit
//! the same derivation (cryptographer item, A9).

use crate::eth::{keccak, u256, Address};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExitEntry {
    pub account: Address,
    pub token: Address,
    pub domain: u32,
    pub available: u128,
    pub locked: u128,
}

pub fn leaf(e: &ExitEntry) -> [u8; 32] {
    keccak(&[
        &[0x00],
        &e.account,
        &e.token,
        &e.domain.to_be_bytes(),
        &u256(e.available),
        &u256(e.locked),
    ])
}

pub fn node(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    if a < b {
        keccak(&[&[0x01], a, b])
    } else {
        keccak(&[&[0x01], b, a])
    }
}

pub fn nullifier(account: &Address, token: &Address, domain: u32, exit_epoch: u64) -> [u8; 32] {
    keccak(&[
        b"ff-exit-nullifier/v1",
        account,
        token,
        &domain.to_be_bytes(),
        &exit_epoch.to_be_bytes(),
    ])
}

/// Built over entries in sorted order (deterministic across replicas and clients).
#[derive(Clone)]
pub struct ExitTree {
    pub entries: Vec<ExitEntry>,
    levels: Vec<Vec<[u8; 32]>>,
}

pub const EMPTY_ROOT: [u8; 32] = [0u8; 32];

impl ExitTree {
    pub fn build(mut entries: Vec<ExitEntry>) -> Self {
        entries.sort();
        let mut levels = vec![entries.iter().map(leaf).collect::<Vec<_>>()];
        while levels.last().map_or(0, |l| l.len()) > 1 {
            let prev = levels.last().expect("level");
            let next = prev
                .chunks(2)
                .map(|c| match c {
                    [a, b] => node(a, b),
                    [a] => *a,
                    _ => unreachable!(),
                })
                .collect();
            levels.push(next);
        }
        Self { entries, levels }
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or(EMPTY_ROOT)
    }

    pub fn proof(&self, mut idx: usize) -> Vec<[u8; 32]> {
        let mut p = Vec::new();
        for l in &self.levels[..self.levels.len().saturating_sub(1)] {
            let sib = idx ^ 1;
            if sib < l.len() {
                p.push(l[sib]);
            }
            idx /= 2;
        }
        p
    }

    /// Changes the balances of entry `idx` and recomputes only its path to the root:
    /// O(log n) hashes. Entries are ordered by (account, token, domain), which are unique, so a
    /// balance change never moves an entry and the result equals [`ExitTree::build`] over the
    /// updated entries.
    pub fn set_balance(&mut self, idx: usize, available: u128, locked: u128) {
        let e = &mut self.entries[idx];
        if e.available == available && e.locked == locked {
            return;
        }
        e.available = available;
        e.locked = locked;
        let mut i = idx;
        self.levels[0][i] = leaf(e);
        for lv in 1..self.levels.len() {
            let below = &self.levels[lv - 1];
            let left = i & !1;
            let h = match below.get(left + 1) {
                Some(b) => node(&below[left], b),
                None => below[left],
            };
            i /= 2;
            self.levels[lv][i] = h;
        }
    }

    /// Applies several balance changes and rehashes each affected node once: a parent shared by
    /// several changed leaves is hashed once per call, not once per leaf. Equivalent to calling
    /// [`ExitTree::set_balance`] for each change in order (a later change to the same index
    /// wins).
    pub fn set_balances(&mut self, changes: &[(usize, u128, u128)]) {
        let mut dirty: Vec<usize> = Vec::with_capacity(changes.len());
        for &(idx, available, locked) in changes {
            let e = &mut self.entries[idx];
            if e.available == available && e.locked == locked {
                continue;
            }
            e.available = available;
            e.locked = locked;
            dirty.push(idx);
        }
        dirty.sort_unstable();
        dirty.dedup();
        for &i in &dirty {
            self.levels[0][i] = leaf(&self.entries[i]);
        }
        for lv in 1..self.levels.len() {
            if dirty.is_empty() {
                break;
            }
            for d in dirty.iter_mut() {
                *d /= 2;
            }
            dirty.dedup();
            for &i in &dirty {
                let below = &self.levels[lv - 1];
                let h = match below.get(2 * i + 1) {
                    Some(b) => node(&below[2 * i], b),
                    None => below[2 * i],
                };
                self.levels[lv][i] = h;
            }
        }
    }

    pub fn find(&self, account: &Address, token: &Address, domain: u32) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| &e.account == account && &e.token == token && e.domain == domain)
    }
}

pub fn verify(root: &[u8; 32], leaf_hash: [u8; 32], proof: &[[u8; 32]]) -> bool {
    &proof.iter().fold(leaf_hash, |h, s| node(&h, s)) == root
}
