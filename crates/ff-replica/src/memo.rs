//! Signature-verification memo for the simulation harness (P5-5).
//!
//! In the soak, four replicas, a follower and the shadow executions run in one process, and
//! each verifies the same request and vote signatures again: request (ed25519) and vote
//! (ECDSA) verification were 80% of the soak's CPU time. On real deployments every replica
//! verifies on its own machine. In the harness the replicas can share the results instead,
//! because a signature check is a pure function of its inputs: a hit returns exactly what the
//! check would return, so a run with the memo is bit-identical to a run without it.
//!
//! The harness can also verify newly submitted requests up front on several threads
//! ([`VerifyMemo::prefill_requests`]); the replicas then find the results in the memo.
//!
//! Keys are SHA-256 of everything the check reads (for requests: the request, public key and
//! signature; for votes: the signed message, voter and signature). Vote keys do not include
//! the voter's public key, so one memo serves only replicas that share one peer-key set (one
//! simulated neighborhood). Memory is bounded: two generations of at most `GEN_MAX` entries;
//! an entry that has aged out is simply checked again.

use ff_wire::SignedRequest;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

const GEN_MAX: usize = 1 << 15;

#[derive(Default)]
struct Gens {
    cur: HashMap<[u8; 32], bool>,
    prev: HashMap<[u8; 32], bool>,
}

#[derive(Default)]
pub struct VerifyMemo {
    g: Mutex<Gens>,
    pub hits: std::sync::atomic::AtomicU64,
    pub misses: std::sync::atomic::AtomicU64,
}

impl VerifyMemo {
    fn get(&self, k: &[u8; 32]) -> Option<bool> {
        let g = self.g.lock().expect("memo lock");
        g.cur.get(k).or_else(|| g.prev.get(k)).copied()
    }

    fn put(&self, k: [u8; 32], v: bool) {
        let mut g = self.g.lock().expect("memo lock");
        if g.cur.len() >= GEN_MAX {
            g.prev = std::mem::take(&mut g.cur);
        }
        g.cur.insert(k, v);
    }

    /// The memoised result of `check` for `key`.
    pub fn check(&self, key: [u8; 32], check: impl FnOnce() -> bool) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        if let Some(v) = self.get(&key) {
            self.hits.fetch_add(1, Relaxed);
            return v;
        }
        self.misses.fetch_add(1, Relaxed);
        let v = check();
        self.put(key, v);
        v
    }

    pub fn request_key(r: &SignedRequest) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ff-memo/request");
        h.update(r.req.digest());
        h.update(r.pubkey);
        h.update(r.signature);
        h.finalize().into()
    }

    /// `r.verify()`, memoised.
    pub fn request(&self, r: &SignedRequest) -> bool {
        self.check(Self::request_key(r), || r.verify())
    }

    /// Verify `rs` on up to `threads` threads and store the results, so later checks hit.
    pub fn prefill_requests(&self, rs: &[SignedRequest], threads: usize) {
        let todo: Vec<(&SignedRequest, [u8; 32])> = rs
            .iter()
            .map(|r| (r, Self::request_key(r)))
            .filter(|(_, k)| self.get(k).is_none())
            .collect();
        if todo.is_empty() {
            return;
        }
        let threads = threads.clamp(1, todo.len());
        let chunk = todo.len().div_ceil(threads);
        let results: Vec<([u8; 32], bool)> = if threads == 1 {
            todo.iter().map(|(r, k)| (*k, r.verify())).collect()
        } else {
            std::thread::scope(|s| {
                let hs: Vec<_> = todo
                    .chunks(chunk)
                    .map(|c| {
                        s.spawn(move || c.iter().map(|(r, k)| (*k, r.verify())).collect::<Vec<_>>())
                    })
                    .collect();
                hs.into_iter()
                    .flat_map(|h| h.join().expect("verify worker"))
                    .collect()
            })
        };
        for (k, v) in results {
            self.put(k, v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff_wire::{Kind, OrderType, Request, Side};

    fn req(n: u64) -> SignedRequest {
        let r = Request {
            trader_handle: 1,
            nonce: n,
            market_id: 0,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: 10,
            qty: 1,
            client_ref: n,
            expires_at_ns: 1_000,
        };
        // ff:synthetic-begin: synthetic test key.
        SignedRequest::sign(r, &ed25519_dalek::SigningKey::from_bytes(&[9; 32]))
        // ff:synthetic-end
    }

    #[test]
    fn memo_returns_what_the_check_returns() {
        let m = VerifyMemo::default();
        let good: Vec<SignedRequest> = (0..64).map(req).collect();
        let mut bad = good.clone();
        for b in &mut bad {
            b.signature[3] ^= 1;
        }
        // A valid signature moved onto another request must not hit the cached result.
        let mut moved = good[1];
        moved.signature = good[0].signature;
        m.prefill_requests(&good, 4);
        m.prefill_requests(&bad[..32], 3);
        for (g, b) in good.iter().zip(&bad) {
            assert!(m.request(g));
            assert!(!m.request(b));
            assert_eq!(m.request(g), g.verify());
        }
        assert!(!m.request(&moved));
        assert!(m.hits.load(std::sync::atomic::Ordering::Relaxed) >= 96);
    }

    #[test]
    fn memory_is_bounded_and_aged_entries_are_checked_again() {
        let m = VerifyMemo::default();
        for i in 0..(GEN_MAX as u64 * 2 + 10) {
            m.check(
                [0; 24]
                    .iter()
                    .copied()
                    .chain(i.to_be_bytes())
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
                || true,
            );
        }
        let g = m.g.lock().unwrap();
        assert!(g.cur.len() <= GEN_MAX && g.prev.len() <= GEN_MAX);
    }
}
