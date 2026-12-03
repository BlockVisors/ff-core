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
//!
//! Retention cap (G-1, 2026-12-03): with long client expiries the cache would still grow with
//! commit rate × expiry (about 1.2 million receipts at the soak's load and the 60 s maximum).
//! So the full receipt is kept only for [`Limits::full_retention_ns`] after commit and for at
//! most [`Limits::max_full`] receipts; older ones are reduced to a stub (request digest, batch
//! sequence and status), dropped a batch at a time once batch time
//! passes the batch's latest expiry. A retry that hits a stub is answered
//! `DuplicateCommittedId`: the receipt id, which is the request digest, with its batch and
//! outcome, so the client still learns it was committed and can fetch the full receipt by id.

use crate::receipt::{Finality, FinalityReceipt, Global};
use ff_book::{FillInfo, Status};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Not seen committed: forward to the replicas.
    Forward,
    /// Byte-identical to a committed request: here is its receipt.
    DuplicateCommitted(Box<FinalityReceipt>),
    /// Byte-identical to a request committed longer ago than the full-receipt retention: its
    /// receipt id (the request digest), batch and outcome.
    DuplicateCommittedId {
        receipt_id: [u8; 32],
        batch_seq: u64,
        status: Status,
    },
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

/// What is left of a receipt past the full-retention window.
struct Stub {
    batch_seq: u64,
    status: Status,
}

/// How much of the cache keeps full receipts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Keep the full receipt this long after commit (batch time).
    pub full_retention_ns: u64,
    /// Keep at most this many full receipts; the oldest are reduced to stubs first.
    pub max_full: usize,
}

impl Default for Limits {
    /// 10 seconds and 250,000 receipts: above the soak's 5-second client expiry and its peak of
    /// about 103,000 receipts, so at today's load every duplicate still gets the full receipt.
    fn default() -> Limits {
        Limits {
            full_retention_ns: 10_000_000_000,
            max_full: 250_000,
        }
    }
}

struct BatchInfo {
    qc_hash: [u8; 32],
    commit_time_ns: u64,
    /// Latest expiry of any cached request in the batch: the row goes once batch time passes it.
    last_expiry_ns: u64,
}

#[derive(Default)]
pub struct Gateway {
    limits: Limits,
    by_digest: BTreeMap<[u8; 32], Entry>,
    /// Stubs by digest.
    stubs: BTreeMap<[u8; 32], Stub>,
    /// Stub digests per batch, in commit order, with the batch's latest expiry: a whole bucket
    /// goes once batch time passes it, so stubs need no per-entry expiry index.
    stub_buckets: VecDeque<(u64, u64, Vec<[u8; 32]>)>,
    /// Full receipts in commit order, for reducing the oldest to stubs.
    full_order: VecDeque<(u64, [u8; 32])>,
    by_expiry: BTreeSet<(u64, [u8; 32])>,
    batches: BTreeMap<u64, BatchInfo>,
    /// Accepted proof windows by last batch sequence (windows cover contiguous ranges).
    windows: BTreeMap<u64, Global>,
    batch_time: u64,
    pub duplicates_answered: u64,
    /// Of those, answered from a stub (receipt id only).
    pub duplicates_by_id: u64,
}

impl Gateway {
    pub fn with_limits(limits: Limits) -> Gateway {
        Gateway {
            limits,
            ..Gateway::default()
        }
    }

    /// Reduce full receipts to stubs: those committed longer ago than the retention, and the
    /// oldest beyond the count cap.
    fn demote(&mut self) {
        let horizon = self
            .batch_time
            .saturating_sub(self.limits.full_retention_ns);
        while let Some(&(t, d)) = self.full_order.front() {
            // Skip rows whose receipt already expired, or was recorded again later.
            let live = self.by_digest.get(&d).is_some_and(|e| {
                self.batches.get(&e.batch_seq).map(|b| b.commit_time_ns) == Some(t)
            });
            if !live {
                self.full_order.pop_front();
                continue;
            }
            if t >= horizon && self.by_digest.len() <= self.limits.max_full {
                break;
            }
            self.full_order.pop_front();
            let e = self.by_digest.remove(&d).expect("live");
            self.by_expiry.remove(&(e.expires_at_ns, d));
            match self.stub_buckets.back_mut() {
                Some((b, last, v)) if *b == e.batch_seq => {
                    *last = (*last).max(e.expires_at_ns);
                    v.push(d);
                }
                _ => self
                    .stub_buckets
                    .push_back((e.batch_seq, e.expires_at_ns, vec![d])),
            }
            self.stubs.insert(
                d,
                Stub {
                    batch_seq: e.batch_seq,
                    status: e.status,
                },
            );
        }
    }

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
        self.stubs.remove(&d);
        self.by_expiry.insert((expires_at_ns, d));
        self.full_order.push_back((r.local_commit_time_ns, d));
        let b = self.batches.entry(r.batch_seq).or_insert(BatchInfo {
            qc_hash: r.qc_hash,
            commit_time_ns: r.local_commit_time_ns,
            last_expiry_ns: 0,
        });
        b.last_expiry_ns = b.last_expiry_ns.max(expires_at_ns);
        if let Some(g) = r.global {
            self.windows.entry(r.batch_seq).or_insert(g);
        }
        self.demote();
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
        // Stubs go a whole batch at a time, once batch time passes the batch's latest expiry
        // (until then a retry past its own expiry is still truthfully answered "committed").
        while self
            .stub_buckets
            .front()
            .is_some_and(|(_, last, _)| *last < self.batch_time)
        {
            let (b, _, v) = self.stub_buckets.pop_front().expect("front");
            for d in v {
                if self.stubs.get(&d).is_some_and(|x| x.batch_seq == b) {
                    self.stubs.remove(&d);
                }
            }
        }
        self.demote();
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
        if let Some(st) = self.stubs.get(digest) {
            self.duplicates_answered += 1;
            self.duplicates_by_id += 1;
            return Reply::DuplicateCommittedId {
                receipt_id: *digest,
                batch_seq: st.batch_seq,
                status: st.status,
            };
        }
        if expires_at_ns < self.batch_time {
            return Reply::Expired;
        }
        Reply::Forward
    }

    /// Receipts the gateway can answer for (full and stubs).
    pub fn len(&self) -> usize {
        self.by_digest.len() + self.stubs.len()
    }

    /// Of those, held as full receipts.
    pub fn full_len(&self) -> usize {
        self.by_digest.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_digest.is_empty() && self.stubs.is_empty()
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

    fn committed(g: &mut Gateway, expires: u64, client_ref: u64, batch: u64, at: u64) -> [u8; 32] {
        let mut s = signed(expires);
        s.req.client_ref = client_ref;
        let s = SignedRequest::sign(s.req, &ed25519_dalek::SigningKey::from_bytes(&[5; 32]));
        let o = Outcome {
            status: Status::Cancelled,
            fills: Vec::new(),
        };
        g.record(&crate::receipt::build(&s, &o, batch, [1; 32], at));
        s.req.digest()
    }

    /// G-1: past the full-retention window, or beyond the count cap, a duplicate is answered
    /// with the receipt id, batch and outcome; it is still refused as expired after expiry.
    #[test]
    fn retention_cap_answers_older_duplicates_by_id() {
        let mut g = Gateway::with_limits(Limits {
            full_retention_ns: 100,
            max_full: 2,
        });
        let a = committed(&mut g, 10_000, 1, 1, 1_000);
        g.on_batch_time(1_000);
        assert!(matches!(g.check(&a, 10_000), Reply::DuplicateCommitted(_)));
        g.on_batch_time(1_101);
        assert_eq!(
            g.check(&a, 10_000),
            Reply::DuplicateCommittedId {
                receipt_id: a,
                batch_seq: 1,
                status: Status::Cancelled
            },
            "past the retention window: id only"
        );
        assert_eq!((g.len(), g.full_len()), (1, 0));
        // Count cap: three full receipts in one instant, the oldest is reduced.
        let b = committed(&mut g, 10_000, 2, 2, 1_200);
        let c = committed(&mut g, 10_000, 3, 3, 1_200);
        let d = committed(&mut g, 10_000, 4, 4, 1_200);
        g.on_batch_time(1_200);
        assert_eq!((g.len(), g.full_len()), (4, 2));
        assert!(matches!(
            g.check(&b, 10_000),
            Reply::DuplicateCommittedId { .. }
        ));
        assert!(matches!(g.check(&c, 10_000), Reply::DuplicateCommitted(_)));
        assert!(matches!(g.check(&d, 10_000), Reply::DuplicateCommitted(_)));
        assert_eq!((g.duplicates_answered, g.duplicates_by_id), (5, 2));
        // Expiry removes stubs too.
        g.on_batch_time(10_001);
        assert!(g.is_empty());
        assert_eq!(g.check(&a, 10_000), Reply::Expired);
        assert!(g.full_order.is_empty(), "no bookkeeping left behind");
    }

    /// Receipts that expire inside the retention window leave no ordering rows behind.
    #[test]
    fn short_expiries_leave_no_bookkeeping() {
        let mut g = Gateway::default();
        for i in 0..1_000u64 {
            committed(&mut g, 1_000 + i * 10 + 5, i, i, 1_000 + i * 10);
            g.on_batch_time(1_000 + i * 10);
        }
        assert!(g.len() <= 2, "{}", g.len());
        assert!(g.full_order.len() <= 2, "{}", g.full_order.len());
    }
}
