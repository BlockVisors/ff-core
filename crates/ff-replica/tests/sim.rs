//! Phase 1 replication gates in deterministic simulation: 0% replica divergence on long replay,
//! view change with undo-journal revert verified against the last committed (golden) root,
//! Byzantine leaders, partitions and checkpoint state transfer.

use ed25519_dalek::SigningKey as EdKey;
use ff_book::{AccountLimits, Engine, MarketCfg};
use ff_replica::replica::{Behavior, Config};
use ff_replica::sim::Sim;
use ff_replica::Replica;
use ff_wire::{Kind, OrderType, Request, Side, SignedRequest};
use k256::ecdsa::SigningKey;

const MS: u64 = 1_000_000;

fn engine() -> Engine {
    let mut e = Engine::new(64, 8192, 1 << 18, 0);
    e.config_add_market(MarketCfg {
        base: 0,
        quote: 1,
        window_lo: 1_000,
        window: 256,
        band_ticks: 0,
        maker_bps: 2,
        taker_bps: 5,
        open: true,
    });
    for a in 1..=16 {
        e.config_account(
            a,
            AccountLimits {
                max_order_qty: 10_000,
                max_notional: u64::MAX / 4,
                max_open_orders: 400,
            },
        );
        e.config_credit(a, 0, 10_000_000);
        e.config_credit(a, 1, 10_000_000_000);
    }
    e
}

fn sim(seed: u64, behaviors: &[Behavior]) -> Sim {
    sim_retaining(seed, behaviors, u64::MAX)
}

fn sim_retaining(seed: u64, behaviors: &[Behavior], retain_batches: u64) -> Sim {
    let keys: Vec<SigningKey> = (0..4u8)
        .map(|i| SigningKey::from_slice(&[i + 1; 32]).unwrap())
        .collect();
    let peers = keys.iter().map(|k| *k.verifying_key()).collect::<Vec<_>>();
    let reps = (0..4)
        .map(|i| {
            let mut r = Replica::new(
                i as u32,
                Config {
                    n: 4,
                    batch_max: 64,
                    t_vc_ns: 20 * MS,
                    max_skew_ns: 50 * MS,
                    checkpoint_every: 25,
                    retain_batches,
                },
                keys[i].clone(),
                peers.clone(),
                engine(),
            );
            r.behavior = *behaviors.get(i).unwrap_or(&Behavior::Honest);
            r.check_reverts = true;
            r
        })
        .collect();
    Sim::new(reps, seed)
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 17
    }
}

/// Signed client flow with per-trader sequential nonces; ~1% bad signatures.
fn workload(n: usize, seed: u64) -> Vec<SignedRequest> {
    let keys: Vec<EdKey> = (0..17u8)
        .map(|i| EdKey::from_bytes(&[i + 100; 32]))
        .collect();
    let mut nonces = [0u64; 17];
    let mut r = Lcg(seed);
    (0..n)
        .map(|i| {
            let id = 1 + (r.next() % 16) as usize;
            let side = if r.next() % 2 == 0 {
                Side::Buy
            } else {
                Side::Sell
            };
            let kind = match r.next() % 10 {
                0 => Kind::Cancel,
                1 => Kind::Replace,
                _ => Kind::New,
            };
            let ty = match r.next() % 6 {
                0 => OrderType::Ioc,
                1 => OrderType::PostOnly,
                _ => OrderType::Limit,
            };
            let px = 1_100 + r.next() % 30 - 15 + if side == Side::Sell { 2 } else { 0 };
            let req = Request {
                trader_handle: id as u32,
                nonce: nonces[id],
                market_id: 0,
                side,
                order_type: ty,
                kind,
                price_ticks: px,
                qty: 1 + r.next() % 40,
                client_ref: (i as u64) % 23,
                expires_at_ns: 30_000_000_000,
            };
            let mut s = SignedRequest::sign(req, &keys[id]);
            if r.next() % 100 == 0 {
                s.signature[5] ^= 1;
            } else {
                nonces[id] += 1;
            }
            s
        })
        .collect()
}

fn feed(s: &mut Sim, reqs: &[SignedRequest], per_ms: usize, until_ms: u64) {
    let mut i = 0;
    let start = s.now;
    while s.now < start + until_ms * MS {
        for _ in 0..per_ms {
            if i < reqs.len() {
                for rep in &mut s.replicas {
                    rep.submit(reqs[i]);
                }
                i += 1;
            }
        }
        let t = s.now + MS;
        s.run_until(t, 250_000);
    }
}

fn assert_safety(s: &Sim) -> u64 {
    // Compare every batch_seq that both replicas still hold (logs may be pruned or start at an
    // installed checkpoint).
    for a in &s.replicas {
        for b in &s.replicas {
            let lo = a.log_base().max(b.log_base()) + 1;
            let hi = a.committed_seq().min(b.committed_seq());
            for seq in lo..=hi {
                assert_eq!(
                    a.batch(seq).map(|x| x.0.hash()),
                    b.batch(seq).map(|x| x.0.hash()),
                    "committed logs of {} and {} diverge at {seq}",
                    a.id,
                    b.id
                );
            }
        }
    }
    let mut divergences = 0;
    for a in &s.replicas {
        for b in &s.replicas {
            for (sa, ra) in &a.roots {
                if let Some((_, rb)) = b.roots.iter().find(|(sb, _)| sb == sa) {
                    if ra != rb {
                        divergences += 1;
                    }
                }
            }
        }
    }
    for r in &s.replicas {
        assert_eq!(
            r.revert_root_mismatches, 0,
            "replica {} revert did not restore the golden root",
            r.id
        );
    }
    divergences
}

#[test]
fn long_replay_zero_divergence() {
    let reqs = workload(12_000, 7);
    let mut s = sim(11, &[]);
    s.drop_per_million = 2_000; // 0.2% message loss
    feed(&mut s, &reqs, 40, 600);
    s.run_until(s.now + 400 * MS, 250_000);
    let div = assert_safety(&s);
    let committed: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
    let pending: Vec<usize> = s.replicas.iter().map(|r| r.mempool_len()).collect();
    eprintln!("committed batches {committed:?}, mempool left {pending:?}, epochs {:?}, delivered {} dropped {}", s.replicas.iter().map(|r| r.epoch).collect::<Vec<_>>(), s.delivered, s.dropped);
    assert_eq!(div, 0);
    assert!(pending.iter().all(|&p| p == 0), "every request committed");
    let max = *committed.iter().max().unwrap();
    assert!(
        committed.iter().all(|&c| c + 2 >= max),
        "all replicas caught up"
    );
    assert!(s.replicas[0].stable_checkpoint.is_some());
    // Commit latency under the simulated network model (20–100 µs one-way): NOT a hardware measurement.
    let r = &s.replicas[1];
    let mut lat: Vec<u64> = r
        .log()
        .iter()
        .map(|(h, _, _)| {
            r.receipts
                .iter()
                .find(|x| x.batch_seq == h.batch_seq)
                .map_or(0, |x| x.local_commit_time_ns - h.batch_time_ns)
        })
        .collect();
    lat.sort_unstable();
    let p = |q: usize| lat[(lat.len() * q).div_ceil(100).max(1) - 1];
    eprintln!(
        "sim commit latency (us): p50={} p99={} max={}",
        p(50) / 1_000,
        p(99) / 1_000,
        lat.last().unwrap() / 1_000
    );
    eprintln!(
        "final state root {:02x?}",
        &s.replicas[0].engine.state_root()[..8]
    );
}

#[test]
fn bad_result_leader_triggers_view_change_and_clean_revert() {
    let reqs = workload(2_000, 8);
    let mut s = sim(12, &[Behavior::BadResult]);
    feed(&mut s, &reqs, 20, 100);
    s.run_until(s.now + 400 * MS, 250_000);
    assert_eq!(assert_safety(&s), 0);
    let faults: usize = s.replicas.iter().map(|r| r.faults_seen.len()).sum();
    assert!(faults > 0, "followers detected the bad commitment");
    assert!(
        s.replicas.iter().all(|r| r.epoch >= 1),
        "moved past the faulty leader's view"
    );
    assert!(
        s.replicas[1..].iter().all(|r| r.mempool_len() == 0),
        "honest replicas committed everything"
    );
    let reverts: u64 = s.replicas.iter().map(|r| r.reverts).sum();
    eprintln!(
        "faults={faults} reverts={reverts} epochs={:?}",
        s.replicas.iter().map(|r| r.epoch).collect::<Vec<_>>()
    );
}

#[test]
fn equivocating_leader_cannot_split_state() {
    let reqs = workload(2_000, 9);
    let mut s = sim(13, &[Behavior::Equivocate]);
    feed(&mut s, &reqs, 20, 100);
    s.run_until(s.now + 400 * MS, 250_000);
    assert_eq!(assert_safety(&s), 0);
    assert!(s.replicas[1..].iter().all(|r| r.mempool_len() == 0));
}

#[test]
fn silent_leader_is_replaced() {
    let reqs = workload(1_000, 10);
    let mut s = sim(14, &[Behavior::Silent]);
    feed(&mut s, &reqs, 20, 50);
    s.run_until(s.now + 400 * MS, 250_000);
    assert_eq!(assert_safety(&s), 0);
    assert!(s.replicas.iter().all(|r| r.epoch >= 1));
    assert!(s.replicas.iter().all(|r| r.mempool_len() == 0));
}

#[test]
fn partitioned_replica_recovers_via_checkpoint_and_log() {
    let reqs = workload(6_000, 11);
    let mut s = sim(15, &[]);
    s.partitioned.insert(3);
    feed(&mut s, &reqs[..4_000], 40, 100);
    s.run_until(s.now + 50 * MS, 250_000);
    let ahead = s.replicas[0].committed_seq();
    assert!(
        ahead > 30 && s.replicas[3].committed_seq() == 0,
        "3 of 4 make progress without replica 3"
    );
    s.partitioned.clear();
    let donor_ckpt = s.replicas[0]
        .stable_checkpoint
        .clone()
        .expect("stable checkpoint");
    assert!(s.replicas[3].install_checkpoint(&donor_ckpt));
    feed(&mut s, &reqs[4_000..], 40, 80);
    s.run_until(s.now + 300 * MS, 250_000);
    assert_eq!(assert_safety(&s), 0);
    let c: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
    eprintln!(
        "after heal committed {c:?}, replica 3 transfers {}",
        s.replicas[3].state_transfers
    );
    assert!(c[3] + 2 >= c[0], "replica 3 caught up");
    assert_eq!(
        s.replicas[3].engine.state_root(),
        s.replicas[0].engine.state_root()
    );
}

#[test]
fn same_seed_same_run() {
    let reqs = workload(1_500, 12);
    let run = || {
        let mut s = sim(16, &[]);
        s.drop_per_million = 5_000;
        feed(&mut s, &reqs, 30, 60);
        s.run_until(s.now + 100 * MS, 250_000);
        s.replicas[2].header_hashes()
    };
    assert_eq!(run(), run());
}

/// Seed sweep: message loss up to 1% and a rotating faulty leader. Safety must always hold.
#[test]
fn seed_sweep_safety() {
    let behaviors = [
        Behavior::Honest,
        Behavior::BadResult,
        Behavior::Equivocate,
        Behavior::Silent,
    ];
    let mut total_batches = 0;
    for seed in 0..24u64 {
        let reqs = workload(1_200, 100 + seed);
        let mut s = sim(1_000 + seed, &[behaviors[(seed % 4) as usize]]);
        s.drop_per_million = (seed % 3) * 5_000;
        feed(&mut s, &reqs, 30, 50);
        s.run_until(s.now + 600 * MS, 250_000);
        assert_eq!(assert_safety(&s), 0, "seed {seed}");
        let honest_left: usize = s.replicas[1..].iter().map(|r| r.mempool_len()).sum();
        if honest_left > 0 {
            for r in &s.replicas {
                eprintln!(
                    "seed {seed} r{} epoch {} committed {} mempool {} {}",
                    r.id,
                    r.epoch,
                    r.committed_seq(),
                    r.mempool_len(),
                    r.debug_state()
                );
            }
        }
        assert_eq!(honest_left, 0, "seed {seed}: liveness");
        total_batches += s.replicas[1].committed_seq();
    }
    eprintln!("seed sweep: 24 runs, {total_batches} committed batches, 0 divergences");
}

#[test]
fn receipts_only_for_committed_requests() {
    let reqs = workload(800, 21);
    let mut s = sim(31, &[Behavior::BadResult]);
    feed(&mut s, &reqs, 20, 40);
    s.run_until(s.now + 300 * MS, 250_000);
    for r in &s.replicas[1..] {
        let committed: usize = r.log().iter().map(|b| b.1.requests.len()).sum();
        assert_eq!(
            r.receipts.len(),
            committed,
            "one receipt per committed request, none for reverted speculation"
        );
        assert!(r.receipts.iter().all(|x| x.finality
            == ff_replica::receipt::Finality::LocallyFinal
            && x.global.is_none()));
        let seqs: Vec<u64> = r.receipts.iter().map(|x| x.batch_seq).collect();
        assert!(seqs.windows(2).all(|w| w[0] <= w[1]));
    }
    // Receipts agree across honest replicas (same status and fills per request).
    let a: Vec<_> = s.replicas[1]
        .receipts
        .iter()
        .map(|x| (x.receipt_id, x.status, x.fills.clone(), x.batch_seq))
        .collect();
    let b: Vec<_> = s.replicas[2]
        .receipts
        .iter()
        .map(|x| (x.receipt_id, x.status, x.fills.clone(), x.batch_seq))
        .collect();
    let n = a.len().min(b.len());
    assert_eq!(a[..n], b[..n]);
}

/// P5-1 / P5-3: history behind the stable checkpoint is pruned, and a replica that fell
/// behind the retained window catches up by checkpoint transfer plus sync.
#[test]
fn bounded_retention_with_checkpoint_catch_up() {
    const RETAIN: u64 = 25;
    let reqs = workload(12_000, 41);
    let mut s = sim_retaining(43, &[], RETAIN);
    s.drop_per_million = 2_000;
    s.partitioned.insert(3);
    feed(&mut s, &reqs[..6_000], 40, 150);
    s.run_until(s.now + 300 * MS, 250_000);
    let behind = s.replicas[0].committed_seq();
    eprintln!("ahead {behind} base {}", s.replicas[0].log_base());
    assert!(
        behind > 2 * RETAIN,
        "the others ran well past the retained window"
    );
    assert!(s.replicas[0].log_base() > 0, "history was pruned");
    s.partitioned.clear();
    feed(&mut s, &reqs[6_000..], 40, 150);
    s.run_until(s.now + 400 * MS, 250_000);
    assert_eq!(assert_safety(&s), 0);
    assert!(s.checkpoint_transfers > 0, "replica 3 needed a checkpoint");
    assert!(s.replicas[3].checkpoint_installs > 0);
    let c: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
    let max = *c.iter().max().unwrap();
    assert!(c.iter().all(|&x| x + 2 >= max), "all caught up: {c:?}");
    let root = s.replicas[0].engine.state_root();
    for r in &s.replicas {
        assert_eq!(r.mempool_len(), 0, "replica {} left requests", r.id);
        if r.committed_seq() == max {
            assert_eq!(r.engine.state_root(), root);
        }
        let [log, receipts, digests, roots, votes, snaps, unspent] = r.retained();
        // Retained window plus at most two checkpoint intervals not yet stable.
        let bound = (RETAIN + 2 * 25 + 2) as usize;
        eprintln!(
            "replica {}: base {} log {log} receipts {receipts} digests {digests} roots {roots} votes {votes} snapshots {snaps} unspent {unspent}",
            r.id,
            r.log_base()
        );
        assert!(log <= bound, "replica {} log {log}", r.id);
        assert!(roots <= bound + 1);
        assert!(receipts <= bound * 64 && digests <= bound * 64);
        assert!(votes <= 16 && snaps <= 4);
    }
}

/// H-1: the signed expiry bounds validity. A request whose expiry is behind the batch time is
/// refused (or rejected Expired if a batch carried it), one signed too far ahead is rejected
/// ExpiryTooFar, neither consumes the nonce, and a byte-identical retry of a committed request is
/// reported as DUPLICATE_COMMITTED instead of re-entering the mempool.
#[test]
fn signed_expiry_bounds_validity_and_replays() {
    use ff_replica::replica::Admission;
    let key = EdKey::from_bytes(&[101; 32]);
    let req = |nonce: u64, expires_at_ns: u64| {
        SignedRequest::sign(
            Request {
                trader_handle: 1,
                nonce,
                market_id: 0,
                side: Side::Buy,
                order_type: OrderType::Limit,
                kind: Kind::New,
                price_ticks: 1_000,
                qty: 1,
                client_ref: nonce,
                expires_at_ns,
            },
            &key,
        )
    };
    let mut s = sim(41, &[]);
    let ok = req(0, 30_000_000_000);
    for rep in &mut s.replicas {
        assert_eq!(rep.submit(ok), Admission::Queued);
    }
    s.run_until(s.now + 50 * MS, 250_000);
    // A retry of the committed request is a duplicate, not a second order.
    for rep in &mut s.replicas {
        assert_eq!(rep.submit(ok), Admission::DuplicateCommitted);
    }
    // Expired against the replicas' latest batch time: refused at admission.
    let stale = req(1, 1);
    for rep in &mut s.replicas {
        assert_eq!(rep.submit(stale), Admission::Expired);
    }
    // Signed further ahead than MAX_TTL_NS: committed, rejected, nonce not consumed.
    let far = req(1, s.now + ff_wire::MAX_TTL_NS + 10 * 1_000_000_000);
    for rep in &mut s.replicas {
        assert_eq!(rep.submit(far), Admission::Queued);
    }
    s.run_until(s.now + 50 * MS, 250_000);
    let next = req(1, 30_000_000_000);
    for rep in &mut s.replicas {
        assert_eq!(rep.submit(next), Admission::Queued);
    }
    s.run_until(s.now + 50 * MS, 250_000);
    let r = &s.replicas[1].receipts;
    let by = |d: [u8; 32]| r.iter().find(|x| x.receipt_id == d).map(|x| x.status);
    assert_eq!(by(ok.req.digest()), Some(ff_book::Status::Accepted));
    assert_eq!(
        by(far.req.digest()),
        Some(ff_book::Status::Rejected(
            ff_book::RejectReason::ExpiryTooFar
        ))
    );
    assert_eq!(by(stale.req.digest()), None);
    assert_eq!(
        by(next.req.digest()),
        Some(ff_book::Status::Accepted),
        "nonce 1 was still free after the ExpiryTooFar reject"
    );
    assert_safety(&s);
}

/// The replay set is bounded by expiry: requests committed ahead of their account nonce sit in
/// the unspent set only until their signed expiry passes the batch time.
#[test]
fn unspent_set_pruned_after_expiry() {
    let key = EdKey::from_bytes(&[102; 32]);
    let mut s = sim(43, &[]);
    // Nonces 5..25 arrive before 0..4: committed but unspendable, expiring at 200 ms.
    for n in 5..25u64 {
        let r = SignedRequest::sign(
            Request {
                trader_handle: 2,
                nonce: n,
                market_id: 0,
                side: Side::Sell,
                order_type: OrderType::Limit,
                kind: Kind::New,
                price_ticks: 2_000,
                qty: 1,
                client_ref: n,
                expires_at_ns: 200 * MS,
            },
            &key,
        );
        for rep in &mut s.replicas {
            rep.submit(r);
        }
    }
    s.run_until(s.now + 50 * MS, 250_000);
    let held = s.replicas[1].retained()[6];
    assert!(held > 0, "ahead-of-nonce requests are held as unspent");
    s.run_until(400 * MS, 250_000);
    // Batch time must advance past the expiry for pruning: submit an unrelated request.
    let tick = SignedRequest::sign(
        Request {
            trader_handle: 3,
            nonce: 0,
            market_id: 0,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: 1,
            qty: 1,
            client_ref: 0,
            expires_at_ns: 30_000_000_000,
        },
        &EdKey::from_bytes(&[103; 32]),
    );
    for rep in &mut s.replicas {
        rep.submit(tick);
    }
    s.run_until(s.now + 50 * MS, 250_000);
    for rep in &s.replicas {
        assert_eq!(rep.retained()[6], 0, "unspent entries dropped after expiry");
    }
    assert_safety(&s);
}

// ---- S3: replicas check a proposed proof window against their own state before signing ----

use ff_replica::attest::{Attestor, ExitTreeTracker, Refusal, SettlementView};
use ff_settle::eth::{address_of, Address};
use ff_settle::exit_tree::{ExitEntry, ExitTree};
use ff_settle::pi::{verify_cert, PublicInputs};

// ff:synthetic-begin: synthetic settlement keys and addresses for the attestation tests.
fn settle_key(i: u8) -> SigningKey {
    SigningKey::from_slice(&[i + 0x41; 32]).unwrap()
}
const VERIFIER: Address = [0x5e; 20];
fn account(a: u32) -> Address {
    let mut x = [0xacu8; 20];
    x[16..].copy_from_slice(&a.to_be_bytes());
    x
}
fn token(asset: u8) -> Address {
    let mut x = [0u8; 20];
    x[0] = 0x70;
    x[19] = asset;
    x
}
// ff:synthetic-end

fn view_of(e: &Engine) -> SettlementView {
    // Full rebuild, independent of the replica's incremental tracker.
    let mut entries = Vec::new();
    for a in 1..=16u32 {
        for asset in 0..2u8 {
            let (av, lk) = e.balance(a, asset);
            entries.push(ExitEntry {
                account: account(a),
                token: token(asset),
                domain: 1,
                available: av as u128,
                locked: lk as u128,
            });
        }
    }
    SettlementView {
        exit_root: ExitTree::build(entries).root(),
        domain_totals: (0..2u8).map(|a| e.total(a)).collect(),
        deposit_chain_head: [0; 32],
        withdrawal_chain_head: [0; 32],
    }
}

fn attestor(i: u8, keep: usize) -> Attestor {
    Attestor::new(
        settle_key(i),
        31_337,
        VERIFIER,
        Box::new(ExitTreeTracker::new(
            (1..=16).map(|a| (a, account(a))).collect(),
            (0..2u8).map(|a| (a, token(a), 1)).collect(),
        )),
        keep,
    )
}

/// A drained 4-replica run with attestors; returns the sim and window 1 = batches 1..=last as
/// the follower would build it.
fn attested_run(keep: [usize; 4]) -> (Sim, PublicInputs) {
    let reqs = workload(2_000, 3);
    let mut s = sim(5, &[]);
    for (i, r) in s.replicas.iter_mut().enumerate() {
        r.set_attestor(attestor(i as u8, keep[i]));
    }
    feed(&mut s, &reqs, 20, 100);
    s.run_until(s.now + 300 * MS, 250_000);
    let last = s.replicas[0].committed_seq();
    assert!(last > 10);
    assert!(s.replicas.iter().all(|r| r.committed_seq() == last));
    let r = &s.replicas[0];
    let view = view_of(&r.engine);
    let pi = PublicInputs {
        chain_id: 31_337,
        verifier: VERIFIER,
        window_id: 1,
        first_batch_seq: 1,
        last_batch_seq: last,
        sigma_prev: engine().state_root(),
        sigma_next: r.engine.state_root(),
        batch_chain_commitment: r.batch(last).unwrap().0.batch_chain_commitment,
        deposit_chain_head: [0; 32],
        withdrawal_chain_head: [0; 32],
        exit_root: view.exit_root,
        domain_totals: view.domain_totals,
        forced_covered: [0; 32],
        forced_processed: 0,
    };
    (s, pi)
}

#[test]
fn replicas_sign_a_window_that_matches_their_own_state() {
    let (mut s, pi) = attested_run([4_096; 4]);
    let sigs: Vec<[u8; 65]> = s
        .replicas
        .iter_mut()
        .map(|r| r.attest_window(&pi).expect("honest window"))
        .collect();
    let members: Vec<Address> = (0..4)
        .map(|i| address_of(settle_key(i).verifying_key()))
        .collect();
    assert_eq!(verify_cert(&pi, &sigs, &members, 1), Ok(4));
    // Asking again for the same inputs is not equivocation.
    assert_eq!(s.replicas[0].attest_window(&pi), Ok(sigs[0]));
}

#[test]
fn a_replica_proposes_the_window_every_replica_signs() {
    let (mut s, pi) = attested_run([4_096; 4]);
    let last = pi.last_batch_seq;
    // Each replica's own proposal is the window the follower built.
    for r in &s.replicas {
        let w = r
            .propose_window(1, 1, last)
            .expect("records cover the window");
        assert_eq!(w.pi, pi);
        assert!(w.forced_verdicts.is_empty());
    }
    let w = s.replicas[2].propose_window(1, 1, last).unwrap();
    let sigs: Vec<[u8; 65]> = s
        .replicas
        .iter_mut()
        .map(|r| r.attest_window(&w.pi).expect("own proposal"))
        .collect();
    let members: Vec<Address> = (0..4)
        .map(|i| address_of(settle_key(i).verifying_key()))
        .collect();
    assert_eq!(verify_cert(&w.pi, &sigs, &members, 1), Ok(4));
    let r = &s.replicas[0];
    assert_eq!(r.propose_window(2, 0, last).err(), Some(Refusal::BadRange));
    assert_eq!(
        r.propose_window(2, last, last - 1).err(),
        Some(Refusal::BadRange)
    );
    assert_eq!(
        r.propose_window(2, last + 1, last + 1).err(),
        Some(Refusal::NotYet)
    );
}

#[test]
fn replicas_rebuild_the_exit_tree_of_any_batch_on_record() {
    let (s, _) = attested_run([4_096, 4_096, 8, 4]);
    let last = s.replicas[0].committed_seq();
    for (i, r) in s.replicas.iter().enumerate() {
        let now = r.exit_tree_at(last).expect("latest batch");
        assert_eq!(now.root(), view_of(&r.engine).exit_root);
        let keep = [4_096, 4_096, 8, 4][i].min(last as usize + 1) as u64;
        // Every batch on record, including those whose records were pruned into the base.
        for seq in last + 1 - keep..=last {
            let t = r.exit_tree_at(seq).expect("on record");
            // Each leaf proves under that batch's root.
            for (k, e) in t.entries.iter().enumerate() {
                assert!(ff_settle::exit_tree::verify(
                    &t.root(),
                    ff_settle::exit_tree::leaf(e),
                    &t.proof(k)
                ));
            }
        }
        if keep < last {
            assert_eq!(
                r.exit_tree_at(last - keep).err(),
                Some(Refusal::Unavailable)
            );
        }
        assert_eq!(r.exit_tree_at(last + 1).err(), Some(Refusal::NotYet));
    }
    // Replicas that kept everything agree on every batch's tree.
    for seq in 0..=last {
        assert_eq!(
            s.replicas[0].exit_tree_at(seq).unwrap().root(),
            s.replicas[1].exit_tree_at(seq).unwrap().root()
        );
    }
}

#[test]
fn replicas_refuse_windows_that_differ_from_their_state() {
    let (mut s, pi) = attested_run([4_096; 4]);
    let r = &mut s.replicas[1];
    let bad = |f: &dyn Fn(&mut PublicInputs)| {
        let mut p = pi.clone();
        f(&mut p);
        p
    };
    let cases: Vec<(PublicInputs, Refusal)> = vec![
        (
            bad(&|p| p.exit_root[0] ^= 1),
            Refusal::Mismatch("exit_root"),
        ),
        (
            bad(&|p| p.sigma_next[3] ^= 1),
            Refusal::Mismatch("sigma_next"),
        ),
        (
            bad(&|p| p.sigma_prev[3] ^= 1),
            Refusal::Mismatch("sigma_prev"),
        ),
        (
            bad(&|p| p.batch_chain_commitment[0] ^= 1),
            Refusal::Mismatch("batch_chain_commitment"),
        ),
        (
            bad(&|p| p.domain_totals[1] += 1),
            Refusal::Mismatch("domain_totals"),
        ),
        (
            bad(&|p| p.forced_processed = 1),
            Refusal::Mismatch("forced_processed"),
        ),
        (
            bad(&|p| p.last_batch_seq -= 1),
            Refusal::Mismatch("sigma_next"),
        ),
        (bad(&|p| p.chain_id = 1), Refusal::WrongChain),
        (bad(&|p| p.verifier[0] ^= 1), Refusal::WrongChain),
        (
            bad(&|p| p.first_batch_seq = p.last_batch_seq + 1),
            Refusal::BadRange,
        ),
        (bad(&|p| p.last_batch_seq += 1), Refusal::NotYet),
    ];
    for (p, want) in cases {
        assert_eq!(r.attest_window(&p), Err(want));
    }
    let refusals = r.attestor().unwrap().refusals;
    assert_eq!(refusals, 10, "NotYet is not counted as a refusal");

    // After signing window 1, a different window 1 is equivocation, and window 2 must start
    // right after it.
    r.attest_window(&pi).expect("honest window");
    assert_eq!(
        r.attest_window(&bad(&|p| p.exit_root[0] ^= 1)),
        Err(Refusal::Equivocation)
    );
    let w2 = bad(&|p| {
        p.window_id = 2;
        p.first_batch_seq = p.last_batch_seq;
    });
    assert_eq!(r.attest_window(&w2), Err(Refusal::Discontinuous));
}

#[test]
fn replica_without_a_record_abstains() {
    // Replica 2 keeps only the last 4 batches, so it has no record of the state before batch 1.
    let (mut s, pi) = attested_run([4_096, 4_096, 4, 4_096]);
    assert_eq!(s.replicas[2].attestor().unwrap().records(), 4);
    assert_eq!(s.replicas[2].attest_window(&pi), Err(Refusal::Unavailable));
    assert!(s.replicas[0].attest_window(&pi).is_ok());
}

// ---- Bridge flows: L1 deposits in batches ----

use ff_replica::bridge::{
    deposits_valid, forced_valid, window_forced_covered, ForcedEntry, ForcedItem, L1View,
    FORCED_DEADLINE_NS, FORCED_KIND_CANCEL, FORCED_KIND_WITHDRAW, FORCED_PREIMAGE_GRACE_NS,
    MAX_DEPOSITS_PER_BATCH,
};
use ff_settle::chains::{deposit_next, Deposit};
use ff_settle::chains::{forced_next, FORCED_APPLIED, FORCED_INVALID};

#[derive(Default)]
struct TestL1 {
    deposits: Vec<(u64, Deposit)>,
    forced: Vec<ForcedEntry>,
    confirm_ns: u64,
}

impl L1View for TestL1 {
    fn confirmed_deposit(&self, id: u64, at_ns: u64) -> Option<Deposit> {
        let (t, d) = self.deposits.get(id.checked_sub(1)? as usize)?;
        (t + self.confirm_ns <= at_ns).then_some(*d)
    }
    fn confirmed_forced(&self, index: u64, at_ns: u64) -> Option<ForcedEntry> {
        let e = self.forced.get(index.checked_sub(1)? as usize)?;
        (e.queued_at_ns + self.confirm_ns <= at_ns).then_some(*e)
    }
}

fn l1_deposit(id: u64, a: u32, asset: u8, amount: u128) -> Deposit {
    Deposit {
        id,
        account: account(a),
        token: token(asset),
        domain: 1,
        amount,
        register: None,
    }
}

fn bridged(e: &mut Engine) {
    for a in 1..=16 {
        e.config_settlement_address(a, account(a));
    }
    for asset in 0..2u8 {
        e.config_bridged_asset(asset, token(asset), 1);
    }
}

#[test]
fn deposits_enter_batches_and_every_replica_credits_them() {
    // 40 deposits, one from an address no account is bound to (it advances the chain only).
    let mut deposits: Vec<(u64, Deposit)> = (1..=40u64)
        .map(|id| {
            (
                id * MS,
                l1_deposit(id, 1 + (id % 16) as u32, (id % 2) as u8, 1_000 + id as u128),
            )
        })
        .collect();
    deposits[9].1.account = [0xee; 20];
    let view = std::sync::Arc::new(TestL1 {
        deposits: deposits.clone(),
        confirm_ns: 5 * MS,
        ..TestL1::default()
    });
    let mut s = sim(17, &[]);
    for r in &mut s.replicas {
        bridged(&mut r.engine);
        r.set_l1_view(view.clone());
    }
    let totals_before: Vec<u128> = (0..2u8).map(|a| s.replicas[0].engine.total(a)).collect();
    // Requests keep leaders proposing; deposits also trigger proposals on their own.
    feed(&mut s, &workload(500, 9), 5, 100);
    s.run_until(s.now + 200 * MS, 250_000);
    let head = deposits
        .iter()
        .fold([0u8; 32], |h, (_, d)| deposit_next(&h, d));
    for r in &s.replicas {
        let b = r.engine.bridge();
        assert_eq!(b.deposits_consumed, 40);
        assert_eq!(b.deposit_head, head);
    }
    let roots: Vec<[u8; 32]> = s.replicas.iter().map(|r| r.engine.state_root()).collect();
    assert!(roots.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(assert_safety(&s), 0);
    // No batch carried more than the cap.
    let r = &s.replicas[0];
    assert!(r
        .log()
        .iter()
        .all(|(_, b, _)| b.deposits.len() <= MAX_DEPOSITS_PER_BATCH));
    // Every deposit counts in the totals: bound ones credited to their accounts, the unbound one
    // (id 10) held unclaimed under its depositing address.
    for asset in 0..2u8 {
        let all: u128 = deposits
            .iter()
            .filter(|(_, d)| d.token == token(asset))
            .map(|(_, d)| d.amount)
            .sum();
        assert_eq!(r.engine.total(asset), totals_before[asset as usize] + all);
    }
    let d10 = deposits[9].1;
    let asset = (0..2u8).find(|&a| token(a) == d10.token).unwrap();
    assert_eq!(r.engine.unclaimed(), &[([0xee; 20], asset, d10.amount)]);
}

#[test]
fn followers_check_deposits_against_their_own_l1_view() {
    let mut e = engine();
    bridged(&mut e);
    let d1 = l1_deposit(1, 3, 1, 500);
    let d2 = l1_deposit(2, 4, 0, 7);
    let view = TestL1 {
        deposits: vec![(10 * MS, d1), (20 * MS, d2)],
        confirm_ns: 5 * MS,
        ..TestL1::default()
    };
    let at = 30 * MS;
    assert!(deposits_valid(&e, Some(&view), &[], at));
    assert!(deposits_valid(&e, Some(&view), &[d1, d2], at));
    // Not confirmed yet at the batch time.
    assert!(!deposits_valid(&e, Some(&view), &[d1, d2], 22 * MS));
    // Skips the cursor, or repeats a deposit.
    assert!(!deposits_valid(&e, Some(&view), &[d2], at));
    assert!(!deposits_valid(&e, Some(&view), &[d1, d1], at));
    // Differs from what L1 says.
    let mut forged = d1;
    forged.amount += 1;
    assert!(!deposits_valid(&e, Some(&view), &[forged], at));
    let mut redirected = d1;
    redirected.account = account(9);
    assert!(!deposits_valid(&e, Some(&view), &[redirected], at));
    // No L1 view: no deposits accepted.
    assert!(!deposits_valid(&e, None, &[d1], at));
    // Once consumed, the cursor moves on.
    let body = ff_replica::BatchBody {
        requests: Vec::new(),
        skipped: Vec::new(),
        deposits: vec![d1],
        forced: Vec::new(),
        config: Vec::new(),
    };
    ff_replica::bridge::execute_body(&mut e, &body, at, None);
    assert_eq!(e.balance(3, 1).0, 10_000_000_000 + 500);
    assert!(deposits_valid(&e, Some(&view), &[d2], at));
    assert!(!deposits_valid(&e, Some(&view), &[d1], at));
}

// ---- Forced inclusion ----

/// A signed request of trader `a` (sim keys), far-expiring, as a client would queue it.
fn forced_request(a: u32, nonce: u64, kind: Kind, asset_or_px: u64, qty: u64) -> SignedRequest {
    let req = Request {
        trader_handle: a,
        nonce,
        market_id: 0,
        side: Side::Buy,
        order_type: OrderType::Limit,
        kind,
        price_ticks: asset_or_px,
        qty,
        client_ref: 9_999,
        expires_at_ns: 3_600_000 * MS,
    };
    SignedRequest::sign(req, &EdKey::from_bytes(&[a as u8 + 100; 32]))
}

fn entry(index: u64, r: &SignedRequest, kind: u8, queued_at_ns: u64) -> ForcedEntry {
    ForcedEntry {
        index,
        digest: r.req.digest(),
        kind,
        queued_at_ns,
    }
}

#[test]
fn forced_entries_are_covered_in_order_with_deterministic_verdicts() {
    let w1 = forced_request(3, 0, Kind::Withdraw, 0, 100);
    let mut bad_sig = forced_request(4, 0, Kind::Withdraw, 0, 100);
    bad_sig.signature[7] ^= 1;
    let wrong_kind = forced_request(5, 0, Kind::Withdraw, 1, 100); // queued as a cancel
    let unpublished = forced_request(6, 0, Kind::Withdraw, 0, 100); // never handed over
    let cancel_unknown = forced_request(7, 0, Kind::Cancel, 1_100, 1);
    let w2 = forced_request(3, 1, Kind::Withdraw, 1, 250);
    let queue = vec![
        entry(1, &w1, FORCED_KIND_WITHDRAW, 10 * MS),
        entry(2, &bad_sig, FORCED_KIND_WITHDRAW, 11 * MS),
        entry(3, &wrong_kind, FORCED_KIND_CANCEL, 12 * MS),
        entry(4, &unpublished, FORCED_KIND_WITHDRAW, 13 * MS),
        entry(5, &cancel_unknown, FORCED_KIND_CANCEL, 14 * MS),
        entry(6, &w2, FORCED_KIND_WITHDRAW, 15 * MS),
    ];
    let view = std::sync::Arc::new(TestL1 {
        forced: queue.clone(),
        confirm_ns: 5 * MS,
        ..TestL1::default()
    });
    let mut s = sim(23, &[]);
    for r in &mut s.replicas {
        bridged(&mut r.engine);
        r.set_l1_view(view.clone());
        for q in [&w1, &bad_sig, &wrong_kind, &cancel_unknown, &w2] {
            r.offer_forced(*q);
        }
    }
    let before = s.replicas[0].engine.balance(3, 0).0;
    let before_5 = s.replicas[0].engine.balance(5, 1);
    let before_q = s.replicas[0].engine.balance(3, 1).0;
    // No ordinary traffic: forced entries alone make leaders propose. The unpublished entry
    // waits out the grace period, and the entries behind it wait with it (FIFO).
    s.run_until(s.now + 200 * MS, 250_000);
    assert_eq!(s.replicas[0].engine.bridge().forced_processed, 3);
    s.run_until(FORCED_PREIMAGE_GRACE_NS + 300 * MS, 250_000);
    let verdicts = [
        FORCED_APPLIED,
        FORCED_INVALID,
        FORCED_INVALID,
        FORCED_INVALID,
        FORCED_INVALID,
        FORCED_APPLIED,
    ];
    let head = queue
        .iter()
        .zip(verdicts)
        .fold([0u8; 32], |h, (e, v)| forced_next(&h, &e.digest, v));
    for r in &s.replicas {
        let b = r.engine.bridge();
        assert_eq!(b.forced_processed, 6);
        assert_eq!(b.forced_head, head);
        assert_eq!(b.withdrawals, 2);
        assert_eq!(r.engine.balance(3, 0).0, before - 100);
        assert_eq!(r.engine.balance(3, 1).0, before_q - 250);
        // Queued as a cancel, signed as a withdrawal: INVALID, and the book never sees it.
        assert_eq!(r.engine.balance(5, 1), before_5);
        assert_eq!(r.engine.nonce(5), 0);
        assert_eq!(r.forced_held(), 0, "covered requests are dropped");
    }
    let roots: Vec<[u8; 32]> = s.replicas.iter().map(|r| r.engine.state_root()).collect();
    assert!(roots.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(assert_safety(&s), 0);
    // The batches carry the verdicts, so a window's coverage hash is a fold over its bodies.
    let items: Vec<ForcedItem> = s.replicas[0]
        .log()
        .iter()
        .flat_map(|(_, b, _)| b.forced.clone())
        .collect();
    assert_eq!(items.len(), 6);
    assert!(items[3].request.is_none());
    assert_eq!(window_forced_covered(&items), head);
}

#[test]
fn followers_check_forced_entries_against_their_own_view() {
    let mut e = engine();
    bridged(&mut e);
    let w1 = forced_request(3, 0, Kind::Withdraw, 0, 100);
    let w2 = forced_request(4, 0, Kind::Withdraw, 0, 100);
    let e1 = entry(1, &w1, FORCED_KIND_WITHDRAW, 10 * MS);
    let e2 = entry(2, &w2, FORCED_KIND_WITHDRAW, 20 * MS);
    let view = TestL1 {
        forced: vec![e1, e2],
        confirm_ns: 5 * MS,
        ..TestL1::default()
    };
    let none = |_: &[u8; 32]| None;
    let holds_w1 = |d: &[u8; 32]| (*d == w1.req.digest()).then_some(w1);
    let item = |e: ForcedEntry, r: Option<SignedRequest>| ForcedItem {
        entry: e,
        request: r,
        verdict: FORCED_INVALID,
    };
    let at = 30 * MS;
    assert!(forced_valid(&e, Some(&view), &none, &[], at));
    assert!(forced_valid(
        &e,
        Some(&view),
        &none,
        &[item(e1, Some(w1)), item(e2, Some(w2))],
        at
    ));
    // Not confirmed yet, out of order, or not what L1 queued.
    assert!(!forced_valid(
        &e,
        Some(&view),
        &none,
        &[item(e1, Some(w1))],
        12 * MS
    ));
    assert!(!forced_valid(
        &e,
        Some(&view),
        &none,
        &[item(e2, Some(w2))],
        at
    ));
    let mut forged = e1;
    forged.kind = FORCED_KIND_CANCEL;
    assert!(!forced_valid(
        &e,
        Some(&view),
        &none,
        &[item(forged, Some(w1))],
        at
    ));
    // A request that does not hash to the queued digest.
    assert!(!forced_valid(
        &e,
        Some(&view),
        &none,
        &[item(e1, Some(w2))],
        at
    ));
    // Without the request: only after the grace period, and only if this follower lacks it too.
    assert!(!forced_valid(&e, Some(&view), &none, &[item(e1, None)], at));
    let late = 10 * MS + FORCED_PREIMAGE_GRACE_NS;
    assert!(forced_valid(
        &e,
        Some(&view),
        &none,
        &[item(e1, None)],
        late
    ));
    assert!(!forced_valid(
        &e,
        Some(&view),
        &holds_w1,
        &[item(e1, None)],
        late
    ));
    // Censorship: once the next entry is past its deadline, a proposal may not leave it out.
    let overdue = 10 * MS + FORCED_DEADLINE_NS;
    assert!(!forced_valid(&e, Some(&view), &none, &[], overdue));
    assert!(forced_valid(
        &e,
        Some(&view),
        &none,
        &[item(e1, None)],
        overdue
    ));
    // No L1 view: no forced entries accepted.
    assert!(!forced_valid(&e, None, &none, &[item(e1, Some(w1))], at));
    assert!(forced_valid(&e, None, &none, &[], at));
}

// ---- Governed config records ----

use ff_book::governed::{proposal_digest, AccountProvision};
use ff_replica::config::{
    config_valid, OpsKeys, SignedBookConfig, CONFIG_GRACE_BATCHES, MAX_CONFIG_PER_BATCH,
};

// ff:synthetic-begin
fn ops_signing_key(i: u8) -> EdKey {
    EdKey::from_bytes(&[0x90 + i; 32])
}
fn invite_public(a: u32) -> [u8; 32] {
    EdKey::from_bytes(&[0xa0 + a as u8; 32])
        .verifying_key()
        .to_bytes()
}
// ff:synthetic-end

fn ops_keys() -> OpsKeys {
    OpsKeys {
        keys: (0..3).map(|i| ops_signing_key(i).verifying_key()).collect(),
        threshold: 2,
    }
}

fn provision_record(id: u64, account: u32, at: u64, signers: &[u8]) -> SignedBookConfig {
    use ed25519_dalek::Signer;
    let provision = AccountProvision {
        tenant: 1,
        account,
        limits: AccountLimits {
            max_order_qty: 100,
            max_notional: 1_000_000,
            max_open_orders: 4,
        },
        invite_key: invite_public(account),
    };
    let d = proposal_digest(id, at, &provision);
    SignedBookConfig {
        proposal_id: id,
        activate_at_batch: at,
        provision,
        signatures: signers
            .iter()
            .map(|&i| (i, ops_signing_key(i).sign(&d).to_bytes()))
            .collect(),
    }
}

#[test]
fn signed_config_records_provision_accounts_on_every_replica_at_their_batch() {
    let mut s = sim(31, &[]);
    for r in &mut s.replicas {
        r.set_ops_keys(ops_keys());
        assert!(r.offer_config(provision_record(1, 40, 6, &[0, 2])));
        // Under-signed, or signed for another record: never held.
        assert!(!r.offer_config(provision_record(2, 41, 6, &[1])));
        let mut moved = provision_record(3, 42, 6, &[0, 1]);
        moved.provision.account = 43;
        assert!(!r.offer_config(moved));
    }
    feed(&mut s, &workload(400, 5), 4, 100);
    s.run_until(s.now + 200 * MS, 250_000);
    assert_eq!(assert_safety(&s), 0);
    let roots: Vec<[u8; 32]> = s.replicas.iter().map(|r| r.engine.state_root()).collect();
    assert!(roots.windows(2).all(|w| w[0] == w[1]));
    for r in &s.replicas {
        assert!(r.engine.account_exists(40));
        assert!(!r.engine.account_exists(41) && !r.engine.account_exists(43));
        assert_eq!(r.engine.provisioned().len(), 1);
        assert_eq!(r.config_held(), 0, "consumed records are dropped");
    }
    // It went in at or after its activation batch, exactly once.
    let r = &s.replicas[0];
    let carried: Vec<u64> = (r.log_base() + 1..=r.committed_seq())
        .filter(|&q| r.batch(q).is_some_and(|b| !b.1.config.is_empty()))
        .collect();
    assert_eq!(carried.len(), 1);
    assert!(carried[0] >= 6, "applied at batch {}", carried[0]);
}

/// The first round is lost while the only pending work is a config record (no client
/// requests): replicas still count it as waiting, time out into a new view and commit it.
#[test]
fn a_lost_round_with_only_config_records_pending_still_commits_them() {
    let mut s = sim(37, &[]);
    for r in &mut s.replicas {
        r.set_ops_keys(ops_keys());
        assert!(r.offer_config(provision_record(1, 40, 1, &[0, 2])));
    }
    // Every message of the first 50 ms is lost (peers not up yet, say).
    s.drop_per_million = 1_000_000;
    s.run_until(s.now + 50 * MS, 250_000);
    assert!(s.replicas.iter().all(|r| r.committed_seq() == 0));
    s.drop_per_million = 0;
    s.run_until(s.now + 2_000 * MS, 250_000);
    assert_eq!(assert_safety(&s), 0);
    for r in &s.replicas {
        assert!(
            r.engine.account_exists(40),
            "replica {} never committed the record",
            r.id
        );
        assert_eq!(r.config_held(), 0);
    }
}

#[test]
fn followers_refuse_bad_or_withheld_config_records() {
    let e = engine();
    let ops = ops_keys();
    let held: std::collections::BTreeMap<u64, SignedBookConfig> = Default::default();
    let ok = provision_record(1, 40, 10, &[0, 2]);
    assert!(config_valid(&e, Some(&ops), &held, &[ok.clone()], 10));
    // Not yet due, without ops keys, tampered, under-signed, duplicated or out of order.
    assert!(!config_valid(&e, Some(&ops), &held, &[ok.clone()], 9));
    assert!(!config_valid(&e, None, &held, &[ok.clone()], 10));
    let mut forged = ok.clone();
    forged.provision.limits.max_order_qty += 1;
    assert!(!config_valid(&e, Some(&ops), &held, &[forged], 10));
    let mut dup_key = ok.clone();
    dup_key.signatures[1] = dup_key.signatures[0];
    assert!(!config_valid(&e, Some(&ops), &held, &[dup_key], 10));
    assert!(!config_valid(
        &e,
        Some(&ops),
        &held,
        &[provision_record(1, 40, 10, &[2])],
        10
    ));
    let two = provision_record(2, 41, 10, &[0, 1]);
    assert!(config_valid(
        &e,
        Some(&ops),
        &held,
        &[ok.clone(), two.clone()],
        10
    ));
    assert!(!config_valid(
        &e,
        Some(&ops),
        &held,
        &[two.clone(), ok.clone()],
        10
    ));
    assert!(!config_valid(
        &e,
        Some(&ops),
        &held,
        &[ok.clone(), ok.clone()],
        10
    ));
    let many: Vec<_> = (1..=MAX_CONFIG_PER_BATCH as u64 + 1)
        .map(|i| provision_record(i, 40 + i as u32, 10, &[0, 1]))
        .collect();
    assert!(!config_valid(&e, Some(&ops), &held, &many, 10));
    // Withholding: a held record may be left out until its grace runs out, not after.
    let held: std::collections::BTreeMap<u64, SignedBookConfig> = [(1, ok.clone())].into();
    assert!(config_valid(
        &e,
        Some(&ops),
        &held,
        &[],
        10 + CONFIG_GRACE_BATCHES - 1
    ));
    assert!(!config_valid(
        &e,
        Some(&ops),
        &held,
        &[],
        10 + CONFIG_GRACE_BATCHES
    ));
    assert!(config_valid(
        &e,
        Some(&ops),
        &held,
        &[ok.clone()],
        10 + CONFIG_GRACE_BATCHES
    ));
    // A full body may leave it out.
    let full: Vec<_> = (2..2 + MAX_CONFIG_PER_BATCH as u64)
        .map(|i| provision_record(i, 40 + i as u32, 10, &[0, 1]))
        .collect();
    assert!(config_valid(
        &e,
        Some(&ops),
        &held,
        &full,
        10 + CONFIG_GRACE_BATCHES
    ));
    // Once consumed, a record is refused again and no longer owed.
    let mut e2 = e.clone();
    ok.apply(&mut e2);
    assert!(!config_valid(&e2, Some(&ops), &held, &[ok.clone()], 30));
    assert!(config_valid(&e2, Some(&ops), &held, &[], 30));
}

// ---------- a replica never signs two headers for one slot, also across a restart ----------

use ff_replica::replica::To;
use ff_replica::Msg;

fn standalone(i: u32) -> Replica {
    let keys: Vec<SigningKey> = (0..4u8)
        .map(|i| SigningKey::from_slice(&[i + 1; 32]).unwrap())
        .collect();
    let peers = keys.iter().map(|k| *k.verifying_key()).collect::<Vec<_>>();
    Replica::new(
        i,
        Config {
            n: 4,
            batch_max: 64,
            t_vc_ns: 20 * MS,
            max_skew_ns: 50 * MS,
            checkpoint_every: 25,
            retain_batches: u64::MAX,
        },
        keys[i as usize].clone(),
        peers,
        engine(),
    )
}

/// The leader's proposal for batch 1 of epoch 0 over `reqs`.
fn proposal(reqs: &[SignedRequest]) -> Msg {
    let mut leader = standalone(0);
    for r in reqs {
        leader.submit(*r);
    }
    let mut out = Vec::new();
    leader.tick(MS, &mut out);
    out.into_iter()
        .find_map(|(to, m)| match (to, m) {
            (To::All, m @ Msg::Propose { .. }) => Some(m),
            _ => None,
        })
        .expect("a proposal")
}

fn prepare_votes(r: &mut Replica, m: Msg) -> usize {
    let mut out = Vec::new();
    r.handle(MS, 0, m, &mut out);
    out.iter()
        .filter(|(_, m)| matches!(m, Msg::Vote(v) if v.phase == ff_replica::Phase::Prepare))
        .count()
}

#[test]
fn a_restarted_replica_does_not_sign_a_second_header_for_the_same_slot() {
    let w = workload(40, 3);
    let (a, b) = (proposal(&w[..10]), proposal(&w[10..20]));
    let mut r = standalone(1);
    assert_eq!(prepare_votes(&mut r, a), 1);
    let saved = r.safety_state();
    assert_eq!(saved.signed.len(), 1);
    // Crash: the replica comes back from genesis (nothing committed yet) with only what it
    // saved. A conflicting proposal for the same slot gets no vote.
    let mut back = standalone(1);
    back.restore_safety(saved.clone());
    assert_eq!(prepare_votes(&mut back, b.clone()), 0);
    // Without the saved state it would have signed both: that is the equivocation saving it
    // prevents.
    let mut forgetful = standalone(1);
    assert_eq!(prepare_votes(&mut forgetful, b), 1);
    // The view never goes back.
    let mut later = standalone(1);
    later.restore_safety(ff_replica::replica::SafetyState { epoch: 7, ..saved });
    assert_eq!(later.epoch, 7);
    assert_eq!(prepare_votes(&mut later, proposal(&w[20..30])), 0);
}

/// A leader that proposed and signed batch 1, then crashed and came back in the same view,
/// proposes the very same header again: a fresh batch would have a new batch time, a header
/// its own saved signature refuses, and the view would be lost.
#[test]
fn a_restarted_leader_proposes_the_header_it_already_signed() {
    let w = workload(40, 3);
    let first = |r: &mut Replica, t: u64| {
        let mut out = Vec::new();
        r.tick(t, &mut out);
        out.into_iter()
            .find_map(|(to, m)| match (to, m) {
                (To::All, Msg::Propose { header, .. }) => Some(header),
                _ => None,
            })
            .expect("a proposal")
    };
    let mut leader = standalone(0);
    for r in &w[..10] {
        leader.submit(*r);
    }
    let h = first(&mut leader, MS);
    let saved = leader.safety_state();
    assert_eq!(saved.proposed.as_ref().map(|p| p.0.hash()), Some(h.hash()));
    // Back from its disk later, with other requests waiting: the same header, signed again.
    let mut back = standalone(0);
    back.restore_safety(saved.clone());
    for r in &w[10..20] {
        back.submit(*r);
    }
    assert_eq!(first(&mut back, 40 * MS).hash(), h.hash());
    assert_eq!(back.faults_total, 0);
    // Back only after its batch time is too old for any replica that has not voted for it:
    // it proposes nothing and hands the view on at once.
    let mut late = standalone(0);
    late.restore_safety(saved.clone());
    for r in &w[10..20] {
        late.submit(*r);
    }
    let mut out = Vec::new();
    late.tick(200 * MS, &mut out);
    assert!(!out.iter().any(|(_, m)| matches!(m, Msg::Propose { .. })));
    assert_eq!(
        (late.epoch, late.views_handed_on, late.faults_total),
        (1, 1, 0)
    );
    // Without the saved proposal it builds another header and refuses to sign it.
    let mut forgetful = standalone(0);
    forgetful.restore_safety(ff_replica::replica::SafetyState {
        proposed: None,
        ..saved
    });
    for r in &w[10..20] {
        forgetful.submit(*r);
    }
    assert_ne!(first(&mut forgetful, 40 * MS).hash(), h.hash());
    assert_eq!(forgetful.faults_total, 1);
}

/// Requests the leader never received (it was down when clients sent them, say) while the
/// followers hold them: the leader keeps committing newer requests, so no view change comes. The
/// followers forward what they have held for a second, and every request commits in the same view.
#[test]
fn requests_only_followers_hold_reach_the_leader_and_commit() {
    let mut s = sim(53, &[]);
    // Fixed delay: each link delivers in order, as the nodes' TCP links do. (With reordering, a
    // proposal that overtakes the previous commit certificate is dropped and the round ends in a
    // view change, which is a separate matter from this test's.)
    s.delay_jitter_ns = 0;
    let leader = s.replicas[0].leader_of(0) as usize;
    // Load runs the whole time (with none, followers holding work would time out into a view
    // change, which already rescues the requests); only the first half skips the leader.
    let reqs = workload(3_000, 53);
    let mut missed = Vec::new();
    let mut i = 0;
    let start = s.now;
    while s.now < start + 3_000 * MS {
        if i < reqs.len() {
            // One in ten valid requests of the first half skips the leader.
            let skip = i < 1_500 && i % 10 == 3 && reqs[i].verify();
            for (k, rep) in s.replicas.iter_mut().enumerate() {
                if !(skip && k == leader) {
                    rep.submit(reqs[i]);
                }
            }
            if skip {
                missed.push(reqs[i].req.digest());
            }
            i += 1;
        }
        let t = s.now + MS;
        s.run_until(t, 250_000);
    }
    assert!(missed.len() >= 100);
    assert_eq!(assert_safety(&s), 0);
    for r in &s.replicas {
        assert_eq!(r.epoch, 0, "no view change was needed");
        let committed: std::collections::BTreeSet<[u8; 32]> = (r.log_base() + 1
            ..=r.committed_seq())
            .flat_map(|q| {
                r.batch(q)
                    .unwrap()
                    .1
                    .requests
                    .iter()
                    .map(|x| x.req.digest())
            })
            .collect();
        for d in &missed {
            assert!(
                committed.contains(d),
                "replica {} lacks a forwarded request",
                r.id
            );
        }
        assert_eq!(r.mempool_expired, 0);
    }
    assert!(s.replicas.iter().map(|r| r.forwarded).sum::<u64>() >= missed.len() as u64);
    assert_eq!(s.replicas[leader].forwards_taken, missed.len() as u64);
}

/// With reordering links, a leader's next proposal sometimes overtakes the previous batch's
/// commit certificate. The follower holds it and takes it up once that batch commits, so the
/// run needs no view change.
#[test]
fn a_proposal_that_overtakes_the_previous_commit_is_held_not_dropped() {
    let mut s = sim(59, &[]);
    s.delay_jitter_ns = 400_000;
    let reqs = workload(3_000, 59);
    feed(&mut s, &reqs, 1, 3_000);
    assert_eq!(assert_safety(&s), 0);
    let taken: u64 = s.replicas.iter().map(|r| r.early_taken).sum();
    assert!(
        taken > 0,
        "no proposal overtook a commit; the test needs more reordering"
    );
    for r in &s.replicas {
        assert_eq!(r.epoch, 0, "replica {} moved to a new view", r.id);
        assert!(r.committed_seq() > 2_000);
    }
}

/// A two-and-two split leaves no side with a quorum, so nothing commits. Replicas keep timing
/// out into new views, each further one waiting longer (backoff), and their view-change messages
/// across the split are lost. Once the split heals they must settle on one view quickly instead
/// of waiting out their timers.
#[test]
fn a_healed_two_two_split_recovers_within_a_few_timeouts() {
    let mut s = sim(61, &[]);
    s.delay_jitter_ns = 0;
    let reqs = workload(20_000, 61);
    let mut i = 0;
    let mut step = |s: &mut Sim, ms: u64| {
        let end = s.now + ms * MS;
        while s.now < end {
            if i < reqs.len() {
                for rep in &mut s.replicas {
                    rep.submit(reqs[i]);
                }
                i += 1;
            }
            let t = s.now + MS;
            s.run_until(t, 250_000);
        }
    };
    let mut worst = 0u64;
    for round in 0..5u32 {
        step(&mut s, 300);
        let side = [round % 4, (round + 1) % 4];
        for a in 0..4u32 {
            for b in 0..4u32 {
                if side.contains(&a) != side.contains(&b) {
                    s.blocked.insert((a, b));
                }
            }
        }
        step(&mut s, 2_000);
        let before: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
        s.blocked.clear();
        let healed = s.now;
        let mut waited = 0;
        while s
            .replicas
            .iter()
            .zip(&before)
            .any(|(r, b)| r.committed_seq() <= *b)
            && waited < 5_000
        {
            step(&mut s, 1);
            waited += 1;
        }
        worst = worst.max((s.now - healed) / MS);
    }
    step(&mut s, 300);
    assert_eq!(assert_safety(&s), 0);
    // The view-change timeout here is 20 ms and backs off to 320 ms. Before the fix, recovery
    // took 223 to 323 ms (a backed-off timer, then a proposal refused as stale); now it is a
    // couple of message delays.
    assert!(
        worst <= 60,
        "a replica committed again only {worst} ms after the heal"
    );
}

/// The two sides of a split time out on their own, so by the heal they can sit in different
/// views, and a leader can hold a proposal it made in its view while the others could not hear
/// it. Replicas that see f+1 peers in a later view join it at once, and a leader whose view forms
/// after its proposal sends that proposal again. Without the resend, recovery here took 330 ms
/// (a fully backed-off timer); the join rule alone does not move this test, as the simulator's
/// sides rarely end two views apart, but it is what the real-node split soak needed.
#[test]
fn split_heals_recover_whatever_views_and_proposals_were_left() {
    use std::collections::BTreeSet;
    let mut split_views = 0u32;
    let mut worst = 0u64;
    for seed in 0..6u64 {
        let mut s = sim(300 + seed, &[]);
        let reqs = workload(20_000, seed);
        let mut i = 0;
        let mut step = |s: &mut Sim, ms: u64| {
            let end = s.now + ms * MS;
            while s.now < end {
                if i < reqs.len() {
                    for rep in &mut s.replicas {
                        rep.submit(reqs[i]);
                    }
                    i += 1;
                }
                let t = s.now + MS;
                s.run_until(t, 250_000);
            }
        };
        for round in 0..4u64 {
            step(&mut s, 300);
            let r = (round + seed) as u32;
            let side = [r % 4, (r + 1 + (r / 4) % 3) % 4];
            // One replica goes first, so its timers run out of step with everyone else's (on real
            // nodes, links do not all drop at the same instant).
            for o in 0..4u32 {
                if o != side[0] {
                    s.blocked.insert((side[0], o));
                    s.blocked.insert((o, side[0]));
                }
            }
            step(&mut s, 30 + 11 * round);
            for a in 0..4u32 {
                for b in 0..4u32 {
                    if side.contains(&a) != side.contains(&b) {
                        s.blocked.insert((a, b));
                    }
                }
            }
            // Long enough for the timers to back off fully, and of varying length so the two
            // sides' timers are out of step at the heal.
            step(&mut s, 1_500 + 97 * round + 31 * seed);
            let epochs: BTreeSet<u64> = s.replicas.iter().map(|r| r.epoch).collect();
            if epochs.len() > 1 {
                split_views += 1;
            }
            let before: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
            s.blocked.clear();
            let healed = s.now;
            let mut waited = 0;
            while s
                .replicas
                .iter()
                .zip(&before)
                .any(|(r, b)| r.committed_seq() <= *b)
                && waited < 5_000
            {
                step(&mut s, 1);
                waited += 1;
            }
            worst = worst.max((s.now - healed) / MS);
        }
        step(&mut s, 300);
        assert_eq!(assert_safety(&s), 0, "seed {seed}");
    }
    assert!(
        split_views > 0,
        "no split ended with the sides in different views"
    );
    // The backed-off timer here is 320 ms; joining takes a resend interval (20 ms) or less.
    assert!(
        worst <= 80,
        "a replica committed again only {worst} ms after the heal ({split_views} splits ended in different views)"
    );
}

/// A replica whose links are slow (half a view-change timeout each way), leader or not, must
/// not stop the others, and must keep up itself once its links are fast again.
#[test]
fn a_slow_replica_never_stalls_the_cluster() {
    for seed in 0..12u64 {
        let mut s = sim(500 + seed, &[]);
        let reqs = workload(20_000, seed);
        let mut i = 0;
        let mut step = |s: &mut Sim, ms: u64| {
            let end = s.now + ms * MS;
            while s.now < end {
                if i < reqs.len() {
                    for rep in &mut s.replicas {
                        rep.submit(reqs[i]);
                    }
                    i += 1;
                }
                let t = s.now + MS;
                s.run_until(t, 250_000);
            }
        };
        for round in 0..4u64 {
            step(&mut s, 300);
            let leader = (s.replicas[0].epoch % 4) as u32;
            let x = if round % 2 == 0 {
                leader
            } else {
                (leader + 1) % 4
            };
            for o in 0..4u32 {
                if o != x {
                    let d = (6 + (seed * 7 + round * 3) % 20) * MS;
                    s.slow.insert((x, o), d);
                    s.slow.insert((o, x), d);
                }
            }
            let mut worst = 0u64;
            let mut last: Vec<(u64, u64)> = s
                .replicas
                .iter()
                .map(|r| (r.committed_seq(), s.now))
                .collect();
            for _ in 0..1_000 {
                step(&mut s, 1);
                for (k, r) in s.replicas.iter().enumerate() {
                    if r.committed_seq() > last[k].0 {
                        last[k] = (r.committed_seq(), s.now);
                    } else if k as u32 != x {
                        worst = worst.max((s.now - last[k].1) / MS);
                    }
                }
            }
            let slow_gap = (s.now - last[x as usize].1) / MS;
            let slow_seq = s.replicas[x as usize].committed_seq();
            let top = s.replicas.iter().map(|r| r.committed_seq()).max().unwrap();
            s.slow.clear();
            step(&mut s, 300);
            let behind = top - slow_seq;
            // The slow replica keeps committing too, a few batches behind.
            assert!(
                slow_gap <= 200 && behind <= 100,
                "seed {seed} round {round}: the slow replica last committed {slow_gap} ms ago, {behind} behind"
            );
            let after: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
            assert!(
                worst <= 100,
                "seed {seed} round {round}: a fast replica waited {worst} ms"
            );
            let lo = *after.iter().min().unwrap();
            let hi = *after.iter().max().unwrap();
            assert!(
                hi - lo <= 5,
                "seed {seed} round {round}: the slow replica did not catch up: {after:?}"
            );
        }
        assert_eq!(assert_safety(&s), 0, "seed {seed}");
    }
}

/// A leader that hears the commit votes for its batch but whose own messages stop getting out
/// commits that batch alone. The others, locked on it, move to a new view whose leader proposes
/// it again; a header names its view, so the same batch is committed there under a second hash.
/// The old leader must adopt that header and catch up, not refuse every batch after it.
#[test]
fn a_leader_that_alone_committed_a_reproposed_batch_catches_up() {
    let mut adopted = 0u64;
    let mut replayed = 0u32;
    for seed in 0..10u64 {
        let mut s = sim(700 + seed, &[]);
        let reqs = workload(20_000, seed);
        let mut i = 0;
        // Advances `us` microseconds, submitting one request every millisecond.
        let mut run = |s: &mut Sim, us: u64| {
            let end = s.now + us * 1_000;
            while s.now < end {
                if s.now % MS < 10_000 && i < reqs.len() {
                    for rep in &mut s.replicas {
                        rep.submit(reqs[i]);
                    }
                    i += 1;
                }
                let t = s.now + 10_000;
                s.run_until(t, 250_000);
            }
        };
        for round in 0..6u64 {
            run(&mut s, (200 + 7 * round + seed) * 1_000);
            let l = (s.replicas[0].epoch % 4) as usize;
            // Small steps until the leader holds a prepare certificate for its next batch (its
            // followers then send their commit votes); cut its outgoing links there. It hears
            // the commit votes, but its commit certificate never gets out.
            for _ in 0..20_000 {
                let r = &s.replicas[l];
                let want = format!("locked=Some(({}, {}))", r.epoch, r.committed_seq() + 1);
                if r.debug_state().contains(&want) {
                    break;
                }
                run(&mut s, 10);
            }
            for o in 0..4u32 {
                if o != l as u32 {
                    s.blocked.insert((l as u32, o));
                }
            }
            run(&mut s, 400_000);
            // What the cut-off leader committed alone, before it adopts the others' header.
            let alone = s.replicas[l].committed_seq();
            let first = s.replicas[l].batch(alone).cloned();
            let before: Vec<_> = (1..alone)
                .filter_map(|q| s.replicas[l].batch(q).cloned())
                .collect();
            s.blocked.clear();
            run(&mut s, 400_000);
            // A restart replays the stored batches, then the stored adopted header: the
            // restarted replica must end on the adopted header, as the running one did.
            if replayed == 0
                && s.replicas[l].last_adopted_seq == alone
                && before.len() as u64 + 1 == alone
            {
                let mut fresh = sim(700 + seed, &[]);
                let r = &mut fresh.replicas[l];
                let mut sink = Vec::new();
                for b in before.into_iter().chain(first) {
                    r.handle(
                        0,
                        l as u32,
                        ff_replica::Msg::SyncResponse { batches: vec![b] },
                        &mut sink,
                    );
                }
                assert_eq!(r.committed_seq(), alone);
                let adopted = s.replicas[l].batch(alone).cloned().expect("still held");
                assert_ne!(r.last_header_hash(), adopted.0.hash());
                assert!(r.replay_adopted(adopted.clone()));
                assert_eq!(r.last_header_hash(), adopted.0.hash());
                replayed += 1;
            }
            let seqs: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
            let (lo, hi) = (*seqs.iter().min().unwrap(), *seqs.iter().max().unwrap());
            assert!(
                hi - lo <= 5,
                "seed {seed} round {round}: a replica is stuck: {seqs:?}"
            );
        }
        assert_eq!(assert_safety(&s), 0, "seed {seed}");
        for r in &s.replicas {
            assert!(
                !r.faults_seen.iter().any(|f| matches!(
                    f,
                    ff_replica::replica::ReplicaFault::ConflictingCommit { .. }
                )),
                "seed {seed}: conflicting commits"
            );
            // A leader whose proposal was dropped proposes the same batch again, so it never
            // has to refuse its own vote (it did, every tick, before).
            assert!(
                !r.faults_seen.iter().any(|f| *f
                    == ff_replica::replica::ReplicaFault::BadProposal(
                        "already signed another header"
                    )),
                "seed {seed}: replica {} refused to sign a second header",
                r.id
            );
        }
        adopted += s.replicas.iter().map(|r| r.headers_adopted).sum::<u64>();
    }
    assert!(
        adopted > 0,
        "no leader was left alone with a re-proposed batch"
    );
}

/// A split that starts while a batch is certified but not yet committed. After the heal the
/// next leader must propose that batch again with its first batch time, long past by then. The
/// others accept it as the certified batch, and the leader does not take it for a stale
/// proposal of its own and hand the view on (which made every next leader do the same: about
/// 365 views in 2 s on real nodes).
#[test]
fn a_split_during_a_certified_batch_recovers_without_a_view_storm() {
    let mut worst_views = 0u64;
    let mut worst_ms = 0u64;
    for seed in 0..10u64 {
        let mut s = sim(900 + seed, &[]);
        let reqs = workload(20_000, seed);
        let mut i = 0;
        let mut run = |s: &mut Sim, us: u64| {
            let end = s.now + us * 1_000;
            while s.now < end {
                if s.now % MS < 10_000 && i < reqs.len() {
                    for rep in &mut s.replicas {
                        rep.submit(reqs[i]);
                    }
                    i += 1;
                }
                let t = s.now + 10_000;
                s.run_until(t, 250_000);
            }
        };
        for round in 0..4u64 {
            run(&mut s, (200 + 7 * round + seed) * 1_000);
            let l = (s.replicas[0].epoch % 4) as usize;
            for _ in 0..20_000 {
                let r = &s.replicas[l];
                let want = format!("locked=Some(({}, {}))", r.epoch, r.committed_seq() + 1);
                if r.debug_state().contains(&want) {
                    break;
                }
                run(&mut s, 10);
            }
            let side = [l as u32, ((l + 1 + round as usize) % 4) as u32];
            for a in 0..4u32 {
                for b in 0..4u32 {
                    if side.contains(&a) != side.contains(&b) {
                        s.blocked.insert((a, b));
                    }
                }
            }
            run(&mut s, 1_000_000);
            let epoch0 = s.replicas.iter().map(|r| r.epoch).max().unwrap();
            let before: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
            s.blocked.clear();
            let healed = s.now;
            while s
                .replicas
                .iter()
                .zip(&before)
                .any(|(r, b)| r.committed_seq() <= *b + 1)
                && s.now - healed < 2_000 * MS
            {
                run(&mut s, 1_000);
            }
            worst_ms = worst_ms.max((s.now - healed) / MS);
            let epoch1 = s.replicas.iter().map(|r| r.epoch).max().unwrap();
            worst_views = worst_views.max(epoch1 - epoch0);
        }
        assert_eq!(assert_safety(&s), 0, "seed {seed}");
    }
    assert!(
        worst_views <= 8 && worst_ms <= 200,
        "after a heal: up to {worst_views} view changes, {worst_ms} ms to commit again"
    );
}

/// With one replica cut off, the other three hold a quorum and must keep committing, whatever
/// the cut replica was doing (leader or follower, mid-round or between rounds).
#[test]
fn one_cut_off_replica_never_stalls_the_others() {
    for seed in 0..8u64 {
        let mut s = sim(100 + seed, &[]);
        s.share_verification();
        let reqs = workload(8_000, seed);
        let mut i = 0;
        let mut step = |s: &mut Sim, ms: u64| {
            let end = s.now + ms * MS;
            while s.now < end {
                if i < reqs.len() {
                    for rep in &mut s.replicas {
                        rep.submit(reqs[i]);
                    }
                    i += 1;
                }
                let t = s.now + MS;
                s.run_until(t, 250_000);
            }
        };
        for round in 0..4u32 {
            step(&mut s, 200 + seed * 7);
            let x = (round + seed as u32) % 4;
            for p in (0..4u32).filter(|p| *p != x) {
                s.blocked.insert((x, p));
                s.blocked.insert((p, x));
            }
            let before: Vec<u64> = s.replicas.iter().map(|r| r.committed_seq()).collect();
            step(&mut s, 1_000);
            for (r, b) in s.replicas.iter().zip(&before) {
                assert!(
                    r.id == x || r.committed_seq() > b + 5,
                    "seed {seed}: with {x} cut off, replica {} stalled at {}",
                    r.id,
                    r.committed_seq()
                );
            }
            s.blocked.clear();
        }
        assert_eq!(assert_safety(&s), 0);
    }
}
