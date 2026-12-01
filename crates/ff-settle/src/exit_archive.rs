//! Node-side exit data for DA mode 1 (open item S6): keep the exit tree of each recent proof
//! window and serve one account's Merkle path once that window is GLOBALLY_FINAL (accepted on
//! L1). A client caches the latest path it received, so it can claim in Exit Mode even if every
//! node goes dark afterwards.
//!
//! Only the requested entry and its sibling hashes leave the node: sibling hashes are keccak
//! digests and reveal no other account's balances. Who may ask for which account is the API
//! layer's job (pilot: authenticated account owner).

use crate::eth::Address;
use crate::exit_tree::{self, leaf, ExitEntry, ExitTree};
use std::collections::VecDeque;

#[derive(Clone)]
pub struct ArchivedWindow {
    pub window_id: u64,
    pub last_batch_seq: u64,
    pub pi_hash: [u8; 32],
    pub tree: ExitTree,
    /// L1 transaction that accepted the window; `None` while it is only submitted.
    pub l1_tx: Option<[u8; 32]>,
}

/// One account's exit path from an accepted window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPath {
    pub window_id: u64,
    pub last_batch_seq: u64,
    pub pi_hash: [u8; 32],
    pub l1_tx: [u8; 32],
    pub exit_root: [u8; 32],
    pub entry: ExitEntry,
    pub leaf: [u8; 32],
    pub proof: Vec<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// No accepted window yet, or the requested one is not (or no longer) held.
    NoAcceptedWindow,
    WindowNotAccepted,
    NotInTree,
}

/// Bounded archive: the newest `keep` windows, accepted or not.
pub struct ExitArchive {
    keep: usize,
    windows: VecDeque<ArchivedWindow>,
}

impl ExitArchive {
    pub fn new(keep: usize) -> Self {
        assert!(keep > 0);
        Self {
            keep,
            windows: VecDeque::new(),
        }
    }

    /// Record a closed window's exit tree (before L1 acceptance).
    pub fn closed(
        &mut self,
        window_id: u64,
        last_batch_seq: u64,
        pi_hash: [u8; 32],
        tree: ExitTree,
    ) {
        self.windows.push_back(ArchivedWindow {
            window_id,
            last_batch_seq,
            pi_hash,
            tree,
            l1_tx: None,
        });
        // Drop the oldest, but never the newest accepted window: clients must always be able to
        // fetch a path from the last GLOBALLY_FINAL state.
        while self.windows.len() > self.keep {
            let newest_accepted = self.windows.iter().rposition(|w| w.l1_tx.is_some());
            if newest_accepted == Some(0) {
                self.windows.remove(1);
            } else {
                self.windows.pop_front();
            }
        }
    }

    /// The window was accepted on L1.
    pub fn accepted(&mut self, window_id: u64, l1_tx: [u8; 32]) -> bool {
        // Newest first: window ids can repeat if the producer restarts.
        match self
            .windows
            .iter_mut()
            .rev()
            .find(|w| w.window_id == window_id)
        {
            Some(w) => {
                w.l1_tx = Some(l1_tx);
                true
            }
            None => false,
        }
    }

    pub fn latest_accepted(&self) -> Option<&ArchivedWindow> {
        self.windows.iter().rev().find(|w| w.l1_tx.is_some())
    }

    pub fn len(&self) -> usize {
        self.windows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    /// Path for (account, token, domain) from `window_id`, or from the latest accepted window.
    pub fn path(
        &self,
        account: &Address,
        token: &Address,
        domain: u32,
        window_id: Option<u64>,
    ) -> Result<ExitPath, PathError> {
        let w = match window_id {
            None => self.latest_accepted().ok_or(PathError::NoAcceptedWindow)?,
            Some(id) => self
                .windows
                .iter()
                .rev()
                .find(|w| w.window_id == id)
                .ok_or(PathError::NoAcceptedWindow)?,
        };
        let l1_tx = w.l1_tx.ok_or(PathError::WindowNotAccepted)?;
        let idx = w
            .tree
            .find(account, token, domain)
            .ok_or(PathError::NotInTree)?;
        let entry = w.tree.entries[idx];
        let proof = w.tree.proof(idx);
        let exit_root = w.tree.root();
        let l = leaf(&entry);
        debug_assert!(exit_tree::verify(&exit_root, l, &proof));
        Ok(ExitPath {
            window_id: w.window_id,
            last_batch_seq: w.last_batch_seq,
            pi_hash: w.pi_hash,
            l1_tx,
            exit_root,
            entry,
            leaf: l,
            proof,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(a: u8, avail: u128) -> ExitEntry {
        ExitEntry {
            account: [a; 20],
            token: [0xee; 20],
            domain: 1,
            available: avail,
            locked: 0,
        }
    }

    fn tree(w: u8) -> ExitTree {
        ExitTree::build(
            (1..=5)
                .map(|a| entry(a, (w as u128) * 100 + a as u128))
                .collect(),
        )
    }

    #[test]
    fn serves_only_accepted_windows_and_keeps_the_newest_accepted() {
        let mut ar = ExitArchive::new(3);
        assert_eq!(
            ar.path(&[1; 20], &[0xee; 20], 1, None),
            Err(PathError::NoAcceptedWindow)
        );
        ar.closed(1, 10, [1; 32], tree(1));
        assert_eq!(
            ar.path(&[1; 20], &[0xee; 20], 1, Some(1)),
            Err(PathError::WindowNotAccepted)
        );
        assert!(ar.accepted(1, [0xaa; 32]));
        let p = ar.path(&[3; 20], &[0xee; 20], 1, None).unwrap();
        assert_eq!((p.window_id, p.entry.available), (1, 103));
        assert!(exit_tree::verify(&p.exit_root, p.leaf, &p.proof));
        assert_eq!(
            ar.path(&[9; 20], &[0xee; 20], 1, None),
            Err(PathError::NotInTree)
        );
        // Windows 2..5 close without acceptance: window 1 (the only accepted one) stays.
        for w in 2..=5 {
            ar.closed(w, 10 * w, [w as u8; 32], tree(w as u8));
        }
        assert_eq!(ar.len(), 3);
        assert_eq!(ar.latest_accepted().map(|w| w.window_id), Some(1));
        ar.accepted(5, [0xbb; 32]);
        let p = ar.path(&[3; 20], &[0xee; 20], 1, None).unwrap();
        assert_eq!((p.window_id, p.entry.available), (5, 503));
    }
}
