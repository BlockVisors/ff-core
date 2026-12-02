//! Gateway duplicate answer (dg decision 2026-12-02, H-1): when a client retries a request
//! byte-for-byte (same digest) after it was committed, the gateway answers
//! `DUPLICATE_COMMITTED` with the receipt it already issued, instead of forwarding a request the
//! replicas would refuse as a replay and leaving the client to time out.
//!
//! The cache keeps each receipt until batch time passes the request's signed expiry. After that
//! an identical retry is refused as expired anyway, so the cache is bounded by
//! `MAX_TTL_NS` times the commit rate. Entries are compact (G-1): only the per-request fields are
//! stored, and the batch's QC hash and commit time and the window's L1 transaction are kept once
//! per batch and per window. A hit rebuilds the receipt exactly as released, at its current
//! finality.

use crate::receipt::{Finality, FinalityReceipt, Global};
use ff_book::{FillInfo, Status};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Not seen committed: forward to the replicas.
    Forward,
    /// Byte-identical to a committed request: here is its receipt.
    DuplicateCommitted(Box<FinalityReceipt>),
    /// Past its signed expiry at the latest batch time.
    Expired,
}

/// Per-request part of a cached receipt. Fields shared by a whole batch (QC hash, commit time)
/// or a whole proof window (L1 transaction) live once in side tables, so a hit rebuilds exactly
/// the receipt the publisher released, at its current finality.
struct Entry {
    expires_at_ns: u64,
    batch_seq: u64,
    client_ref: u64,
    account: u32,
    market_id: u32,
    kind: ff_wire::Kind,
    status: Status,
    fills: Box<[FillInfo]>,
}

struct BatchInfo {
    qc_hash: [u8; 32],
    commit_time_ns: u64,
    /// Latest expiry of any cached request in the batch: the row goes once batch time passes it.
    last_expiry_ns: u64,
}

#[derive(Default)]
pub struct Gateway {
    by_digest: BTreeMap<[u8; 32], Entry>,
    by_expiry: BTreeSet<(u64, [u8; 32])>,
    batches: BTreeMap<u64, BatchInfo>,
    /// Accepted proof windows by last batch sequence (windows cover contiguous ranges).
    windows: BTreeMap<u64, Global>,
    batch_time: u64,
    pub duplicates_answered: u64,
}

impl Gateway {
    /// A receipt the publisher released.
    pub fn record(&mut self, r: &FinalityReceipt) {
        let expires_at_ns = r.expires_at_ns;
        if expires_at_ns < self.batch_time {
            return;
        }
        let d = r.receipt_id; // receipt_id is the request digest
        let e = Entry {
            expires_at_ns,
            batch_seq: r.batch_seq,
            client_ref: r.client_ref,
            account: r.account,
            market_id: r.market_id,
            kind: r.kind,
            status: r.status,
            fills: r.fills.clone().into_boxed_slice(),
        };
        if let Some(old) = self.by_digest.insert(d, e) {
            self.by_expiry.remove(&(old.expires_at_ns, d));
        }
        self.by_expiry.insert((expires_at_ns, d));
        let b = self.batches.entry(r.batch_seq).or_insert(BatchInfo {
            qc_hash: r.qc_hash,
            commit_time_ns: r.local_commit_time_ns,
            last_expiry_ns: 0,
        });
        b.last_expiry_ns = b.last_expiry_ns.max(expires_at_ns);
        if let Some(g) = r.global {
            self.windows.entry(r.batch_seq).or_insert(g);
        }
    }

    /// Batch time advanced: forget receipts whose requests can no longer be retried.
    pub fn on_batch_time(&mut self, t: u64) {
        self.batch_time = self.batch_time.max(t);
        while let Some(&(e, d)) = self.by_expiry.first() {
            if e >= self.batch_time {
                break;
            }
            self.by_expiry.pop_first();
            self.by_digest.remove(&d);
        }
        while self
            .batches
            .first_key_value()
            .is_some_and(|(_, b)| b.last_expiry_ns < self.batch_time)
        {
            self.batches.pop_first();
        }
        let oldest = self.batches.first_key_value().map_or(u64::MAX, |(k, _)| *k);
        while self
            .windows
            .first_key_value()
            .is_some_and(|(k, _)| *k < oldest)
        {
            self.windows.pop_first();
        }
    }

    /// Receipts at or below `batch_seq` became GLOBALLY_FINAL. One row per window, no scan.
    pub fn upgrade_through(&mut self, batch_seq: u64, g: Global) {
        self.windows.insert(batch_seq, g);
    }

    fn rebuild(&self, d: &[u8; 32], e: &Entry) -> Option<FinalityReceipt> {
        let b = self.batches.get(&e.batch_seq)?;
        let global = self.windows.range(e.batch_seq..).next().map(|(_, g)| *g);
        Some(FinalityReceipt {
            receipt_id: *d,
            client_ref: e.client_ref,
            account: e.account,
            market_id: e.market_id,
            kind: e.kind,
            status: e.status,
            reject_reason: match e.status {
                Status::Rejected(r) => Some(r),
                _ => None,
            },
            fills: e.fills.to_vec(),
            finality: if global.is_some() {
                Finality::GloballyFinal
            } else {
                Finality::LocallyFinal
            },
            batch_seq: e.batch_seq,
            qc_hash: b.qc_hash,
            local_commit_time_ns: b.commit_time_ns,
            global,
            expires_at_ns: e.expires_at_ns,
        })
    }

    pub fn check(&mut self, digest: &[u8; 32], expires_at_ns: u64) -> Reply {
        if let Some(r) = self
            .by_digest
            .get(digest)
            .and_then(|e| self.rebuild(digest, e))
        {
            self.duplicates_answered += 1;
            return Reply::DuplicateCommitted(Box::new(r));
        }
        if expires_at_ns < self.batch_time {
            return Reply::Expired;
        }
        Reply::Forward
    }

    pub fn len(&self) -> usize {
        self.by_digest.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_digest.is_empty()
    }

    /// Side-table sizes (batch rows, window rows), for the soak's memory gauges.
    pub fn side_tables(&self) -> (usize, usize) {
        (self.batches.len(), self.windows.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff_book::{Outcome, Status};
    use ff_wire::{Kind, OrderType, Request, Side, SignedRequest};

    fn signed(expires: u64) -> SignedRequest {
        let req = Request {
            trader_handle: 3,
            nonce: 9,
            market_id: 0,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind: Kind::Cancel,
            price_ticks: 0,
            qty: 0,
            client_ref: 4,
            expires_at_ns: expires,
        };
        SignedRequest::sign(req, &ed25519_dalek::SigningKey::from_bytes(&[5; 32]))
    }

    #[test]
    fn duplicate_committed_until_expiry_then_expired() {
        let mut g = Gateway::default();
        let s = signed(1_000);
        let d = s.req.digest();
        assert_eq!(g.check(&d, 1_000), Reply::Forward);
        let o = Outcome {
            status: Status::Cancelled,
            fills: Vec::new(),
        };
        let rc = crate::receipt::build(&s, &o, 7, [1; 32], 500);
        g.record(&rc);
        g.on_batch_time(600);
        match g.check(&d, 1_000) {
            Reply::DuplicateCommitted(r) => assert_eq!(*r, rc, "the exact receipt released"),
            other => panic!("{other:?}"),
        }
        let gl = Global {
            l1_chain_id: 31337,
            l1_tx_hash: [2; 32],
            proof_window_id: 1,
        };
        g.upgrade_through(7, gl);
        let mut upgraded = rc.clone();
        upgraded.upgrade(gl);
        assert_eq!(
            g.check(&d, 1_000),
            Reply::DuplicateCommitted(Box::new(upgraded))
        );
        // A new expiry is a new request, even for the same intent.
        let fresh = signed(1_500);
        assert_eq!(g.check(&fresh.req.digest(), 1_500), Reply::Forward);
        g.on_batch_time(1_001);
        assert!(g.is_empty(), "forgotten once it can no longer be retried");
        assert_eq!(g.side_tables(), (0, 0), "batch and window rows go with it");
        assert_eq!(g.check(&d, 1_000), Reply::Expired);
        assert_eq!(g.duplicates_answered, 2);
    }
}
