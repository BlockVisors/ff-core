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
    let logs: Vec<Vec<[u8; 32]>> = s.replicas.iter().map(|r| r.header_hashes()).collect();
    for a in 0..logs.len() {
        for b in 0..logs.len() {
            let n = logs[a].len().min(logs[b].len());
            assert_eq!(
                logs[a][..n],
                logs[b][..n],
                "committed logs of {a} and {b} diverge"
            );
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
    let donor_log = s.replicas[0].log().to_vec();
    assert!(s.replicas[3].install_checkpoint(&donor_ckpt, &donor_log));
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
