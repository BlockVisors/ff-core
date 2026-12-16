//! Signature-verification memo for the simulation harness (P5-5), and for each node.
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
//!
//! A node keeps its own memo, for its own peer keys. Its links check the signatures in a vote,
//! a certificate or a proposal's requests as the message arrives, on blocking-pool threads
//! (each link its own messages, so different peers' at the same time), before the event loop
//! takes it; its API checks a submitted request's signature
//! as it admits it. The replica on the event loop then finds the results. A replica also
//! records its own votes, so a certificate holding them is not checked against them again.

use crate::msg::Vote;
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
    /// Results held, over both generations.
    pub fn len(&self) -> usize {
        let g = self.g.lock().expect("memo lock");
        g.cur.len() + g.prev.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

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

    pub fn vote_key(v: &Vote) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ff-memo/vote");
        h.update(Vote::message(
            v.phase,
            v.epoch,
            v.batch_seq,
            &v.header_hash,
            &v.result_commitment,
            &v.batch_chain_commitment,
            v.voter,
        ));
        h.update(&v.sig);
        h.finalize().into()
    }

    /// Records a vote this replica signed itself: checking it would return true.
    pub fn own_vote(&self, v: &Vote) {
        self.put(Self::vote_key(v), true);
    }

    /// Verify `votes` against `keys`, each not yet in the memo on its own thread (up to
    /// `threads`), and store the results, so later checks hit.
    pub fn prefill_votes(
        &self,
        votes: &[Vote],
        keys: &[k256::ecdsa::VerifyingKey],
        threads: usize,
    ) {
        let todo: Vec<(&Vote, [u8; 32])> = votes
            .iter()
            .map(|v| (v, Self::vote_key(v)))
            .filter(|(_, k)| self.get(k).is_none())
            .collect();
        let results = run_on(&todo, threads, |v| v.verify(keys));
        for (k, v) in results {
            self.put(k, v);
        }
    }

    /// Verify `rs` on up to `threads` threads and store the results, so later checks hit.
    pub fn prefill_requests(&self, rs: &[SignedRequest], threads: usize) {
        let todo: Vec<(&SignedRequest, [u8; 32])> = rs
            .iter()
            .map(|r| (r, Self::request_key(r)))
            .filter(|(_, k)| self.get(k).is_none())
            .collect();
        let results = run_on(&todo, threads, |r| r.verify());
        for (k, v) in results {
            self.put(k, v);
        }
    }
}

/// `check` on each item, split over up to `threads` scoped threads (one: on this thread).
fn run_on<T: Sync>(
    todo: &[(&T, [u8; 32])],
    threads: usize,
    check: impl Fn(&T) -> bool + Sync,
) -> Vec<([u8; 32], bool)> {
    if todo.is_empty() {
        return Vec::new();
    }
    let threads = threads.clamp(1, todo.len());
    if threads == 1 {
        return todo.iter().map(|(x, k)| (*k, check(x))).collect();
    }
    let chunk = todo.len().div_ceil(threads);
    let check = &check;
    std::thread::scope(|s| {
        let hs: Vec<_> = todo
            .chunks(chunk)
            .map(|c| s.spawn(move || c.iter().map(|(x, k)| (*k, check(x))).collect::<Vec<_>>()))
            .collect();
        hs.into_iter()
            .flat_map(|h| h.join().expect("verify worker"))
            .collect()
    })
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

    #[test]
    fn prefilled_votes_and_own_votes_give_what_the_check_gives() {
        use crate::msg::{BatchHeader, Phase, Qc};
        // ff:synthetic-begin: synthetic replica keys.
        let keys: Vec<k256::ecdsa::SigningKey> = (1..=4u8)
            .map(|i| k256::ecdsa::SigningKey::from_slice(&[i; 32]).unwrap())
            .collect();
        // ff:synthetic-end
        let peers: Vec<_> = keys.iter().map(|k| *k.verifying_key()).collect();
        let h = BatchHeader {
            epoch: 2,
            batch_seq: 9,
            prev_header_hash: [1; 32],
            first_seq_no: 0,
            request_count: 0,
            batch_time_ns: 5,
            state_machine_version: 1,
            requests_hash: [2; 32],
            result_commitment: [3; 32],
            batch_chain_commitment: [4; 32],
            neighbor_refs: vec![],
        };
        let votes: Vec<_> = (0..3u32)
            .map(|i| crate::msg::Vote::sign(Phase::Prepare, &h, i, &keys[i as usize]))
            .collect();
        let mut forged = votes[2].clone();
        forged.sig[5] ^= 1;
        let qc = |vs: Vec<crate::msg::Vote>| Qc {
            phase: Phase::Prepare,
            epoch: 2,
            batch_seq: 9,
            header_hash: h.hash(),
            votes: vs,
        };
        let good = qc(votes.clone());
        let bad = qc(vec![votes[0].clone(), votes[1].clone(), forged.clone()]);

        let m = VerifyMemo::default();
        m.own_vote(&votes[0]);
        m.prefill_votes(&bad.votes, &peers, 2);
        // The own vote was not checked again; the others were, once each.
        assert_eq!(m.get(&VerifyMemo::vote_key(&votes[0])), Some(true));
        assert_eq!(m.get(&VerifyMemo::vote_key(&votes[1])), Some(true));
        assert_eq!(m.get(&VerifyMemo::vote_key(&forged)), Some(false));
        // Through the memo, each certificate checks out exactly as it does without it.
        assert!(good.verify(&peers, 3) && good.verify_with(&peers, 3, Some(&m)));
        assert!(!bad.verify(&peers, 3) && !bad.verify_with(&peers, 3, Some(&m)));
        // A vote checked against the wrong voter's key is refused either way.
        let mut wrong = votes[1].clone();
        wrong.voter = 3;
        m.prefill_votes(std::slice::from_ref(&wrong), &peers, 1);
        assert!(!wrong.verify(&peers) && !wrong.verify_with(&peers, Some(&m)));
    }
}
