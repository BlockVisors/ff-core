//! Gateway duplicate answer (dg decision 2026-12-02, H-1): when a client retries a request
//! byte-for-byte (same digest) after it was committed, the gateway answers
//! `DUPLICATE_COMMITTED` with the receipt it already issued, instead of forwarding a request the
//! replicas would refuse as a replay and leaving the client to time out.
//!
//! The cache keeps each receipt until batch time passes the request's signed expiry. After that
//! an identical retry is refused as expired anyway, so the cache is bounded by
//! `MAX_TTL_NS` times the commit rate.

use crate::receipt::{Finality, FinalityReceipt, Global};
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

#[derive(Default)]
pub struct Gateway {
    by_digest: BTreeMap<[u8; 32], (u64, FinalityReceipt)>,
    by_expiry: BTreeSet<(u64, [u8; 32])>,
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
        if let Some((old, _)) = self.by_digest.insert(d, (expires_at_ns, r.clone())) {
            self.by_expiry.remove(&(old, d));
        }
        self.by_expiry.insert((expires_at_ns, d));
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
    }

    /// Receipts at or below `batch_seq` became GLOBALLY_FINAL.
    pub fn upgrade_through(&mut self, batch_seq: u64, g: Global) {
        for (_, r) in self.by_digest.values_mut() {
            if r.batch_seq <= batch_seq && r.finality == Finality::LocallyFinal {
                r.upgrade(g);
            }
        }
    }

    pub fn check(&mut self, digest: &[u8; 32], expires_at_ns: u64) -> Reply {
        if let Some((_, r)) = self.by_digest.get(digest) {
            self.duplicates_answered += 1;
            return Reply::DuplicateCommitted(Box::new(r.clone()));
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
            Reply::DuplicateCommitted(r) => {
                assert_eq!((r.batch_seq, r.status), (7, Status::Cancelled));
                assert_eq!(r.finality, Finality::LocallyFinal);
            }
            other => panic!("{other:?}"),
        }
        let gl = Global {
            l1_chain_id: 31337,
            l1_tx_hash: [2; 32],
            proof_window_id: 1,
        };
        g.upgrade_through(7, gl);
        assert!(matches!(
            g.check(&d, 1_000),
            Reply::DuplicateCommitted(r) if r.finality == Finality::GloballyFinal
        ));
        // A new expiry is a new request, even for the same intent.
        let fresh = signed(1_500);
        assert_eq!(g.check(&fresh.req.digest(), 1_500), Reply::Forward);
        g.on_batch_time(1_001);
        assert!(g.is_empty(), "forgotten once it can no longer be retried");
        assert_eq!(g.check(&d, 1_000), Reply::Expired);
        assert_eq!(g.duplicates_answered, 2);
    }
}
