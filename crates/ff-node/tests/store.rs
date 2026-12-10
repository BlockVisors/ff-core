//! The on-disk log: records come back in order; a torn tail is dropped; corruption, another
//! genesis book or another replica's file is refused.
// ff:synthetic-begin (test values)

use ff_node::store::{Record, Store, StoreError};
use ff_replica::{BatchBody, BatchHeader, CheckpointVote, Phase, Qc};
use k256::ecdsa::SigningKey;
use std::path::PathBuf;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ff-node-store-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn batch(seq: u64) -> (BatchHeader, BatchBody, Qc) {
    let h = BatchHeader {
        epoch: 0,
        batch_seq: seq,
        prev_header_hash: [seq as u8; 32],
        first_seq_no: seq * 10,
        request_count: 0,
        batch_time_ns: seq * 1_000,
        state_machine_version: 1,
        requests_hash: [1; 32],
        result_commitment: [2; 32],
        batch_chain_commitment: [3; 32],
        neighbor_refs: vec![],
    };
    let q = Qc {
        phase: Phase::Commit,
        epoch: 0,
        batch_seq: seq,
        header_hash: h.hash(),
        votes: vec![],
    };
    (
        h,
        BatchBody {
            requests: vec![],
            skipped: vec![],
            deposits: vec![],
            forced: vec![],
            config: vec![],
        },
        q,
    )
}

fn vote(seq: u64, voter: u32) -> CheckpointVote {
    CheckpointVote::sign(
        seq,
        [9; 32],
        voter,
        &SigningKey::from_slice(&[voter as u8 + 1; 32]).unwrap(),
    )
}

fn read(d: &std::path::Path, root: [u8; 32], id: u32) -> Result<(Store, Vec<String>), StoreError> {
    let mut seen = Vec::new();
    let s = Store::open(d, root, id, |r| {
        seen.push(match r {
            Record::Batch(b) => format!("b{}", b.0.batch_seq),
            Record::Checkpoint(v) => format!("c{}/{}", v.batch_seq, v.voter),
            Record::Snapshot(c) => format!("s{}", c.batch_seq),
        });
        Ok(())
    })?;
    Ok((s, seen))
}

fn write_five(d: &std::path::Path) {
    let (mut s, seen) = read(d, [5; 32], 2).unwrap();
    assert!(seen.is_empty());
    for i in 1..=5 {
        s.append_batch(&batch(i)).unwrap();
        if i == 4 {
            s.append_checkpoint(&[vote(4, 0), vote(4, 1), vote(4, 2)])
                .unwrap();
        }
    }
    s.sync().unwrap();
}

#[test]
fn records_come_back_in_order_and_batches_can_be_read_by_number() {
    let d = dir("order");
    write_five(&d);
    let (s, seen) = read(&d, [5; 32], 2).unwrap();
    assert_eq!(seen, ["b1", "b2", "b3", "b4", "c4/0", "c4/1", "c4/2", "b5"]);
    assert_eq!((s.stored_seq(), s.checkpoint_seq), (5, 4));
    assert!(!s.truncated_tail);
    let b = s.read_batches(2, 4, 64).unwrap();
    assert_eq!(b, vec![batch(2), batch(3), batch(4)]);
    assert_eq!(s.read_batches(4, 99, 1).unwrap(), vec![batch(4)]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_torn_tail_is_dropped_and_the_log_continues() {
    let d = dir("torn");
    write_five(&d);
    let f = d.join("node.log");
    let len = std::fs::metadata(&f).unwrap().len();
    // A crash in the middle of writing batch 5.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&f)
        .unwrap()
        .set_len(len - 20)
        .unwrap();
    let (mut s, seen) = read(&d, [5; 32], 2).unwrap();
    assert!(s.truncated_tail);
    assert_eq!(seen.last().unwrap(), "c4/2");
    assert_eq!(s.stored_seq(), 4);
    s.append_batch(&batch(5)).unwrap();
    s.sync().unwrap();
    let (s, seen) = read(&d, [5; 32], 2).unwrap();
    assert!(!s.truncated_tail);
    assert_eq!(seen.last().unwrap(), "b5");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn corruption_and_foreign_logs_are_refused() {
    let d = dir("corrupt");
    write_five(&d);
    assert!(matches!(read(&d, [6; 32], 2), Err(StoreError::WrongNode)));
    assert!(matches!(read(&d, [5; 32], 3), Err(StoreError::WrongNode)));
    let f = d.join("node.log");
    let mut bytes = std::fs::read(&f).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    std::fs::write(&f, &bytes).unwrap();
    assert!(matches!(
        read(&d, [5; 32], 2),
        Err(StoreError::Corrupt { .. })
    ));
    let _ = std::fs::remove_dir_all(&d);
}

/// Batches and stable checkpoints from a real 4-replica run.
fn replica_run() -> (
    Vec<(BatchHeader, BatchBody, Qc)>,
    Vec<ff_replica::replica::Checkpoint>,
) {
    use ff_book::{AccountLimits, Engine, MarketCfg};
    use ff_replica::replica::Config;
    use ff_replica::sim::Sim;
    use ff_replica::Replica;
    use ff_wire::{Kind, OrderType, Request, Side, SignedRequest};
    const MS: u64 = 1_000_000;
    let keys: Vec<SigningKey> = (0..4u8)
        .map(|i| SigningKey::from_slice(&[i + 1; 32]).unwrap())
        .collect();
    let peers = keys.iter().map(|k| *k.verifying_key()).collect::<Vec<_>>();
    let book = || {
        let mut e = Engine::new(16, 1024, 1 << 16, 0);
        e.config_add_market(MarketCfg {
            base: 0,
            quote: 1,
            window_lo: 1_000,
            window: 64,
            band_ticks: 0,
            maker_bps: 2,
            taker_bps: 5,
            open: true,
        });
        for a in 1..=4 {
            e.config_account(
                a,
                AccountLimits {
                    max_order_qty: 1_000,
                    max_notional: u64::MAX / 4,
                    max_open_orders: 100,
                },
            );
            e.config_credit(a, 0, 1_000_000);
            e.config_credit(a, 1, 1_000_000_000);
        }
        e
    };
    let reps = (0..4)
        .map(|i| {
            Replica::new(
                i,
                Config {
                    n: 4,
                    batch_max: 2,
                    t_vc_ns: 20 * MS,
                    max_skew_ns: 50 * MS,
                    checkpoint_every: 10,
                    retain_batches: u64::MAX,
                },
                keys[i as usize].clone(),
                peers.clone(),
                book(),
            )
        })
        .collect();
    let mut s = Sim::new(reps, 3);
    let mut ckpts = Vec::new();
    for n in 0..120u64 {
        let t = 1 + (n % 4) as u32;
        let r = SignedRequest::sign(
            Request {
                trader_handle: t,
                nonce: n / 4,
                market_id: 0,
                side: if n % 2 == 0 { Side::Buy } else { Side::Sell },
                order_type: OrderType::Limit,
                kind: Kind::New,
                price_ticks: 1_010 + n % 5,
                qty: 1 + n % 3,
                client_ref: n,
                expires_at_ns: 30_000_000_000,
            },
            &ed25519_dalek::SigningKey::from_bytes(&[t as u8 + 100; 32]),
        );
        for rep in s.replicas.iter_mut() {
            rep.submit(r);
        }
        s.run_until((n + 1) * MS, 100_000);
        if let Some(c) = &s.replicas[0].stable_checkpoint {
            if ckpts
                .last()
                .map_or(true, |x: &ff_replica::replica::Checkpoint| {
                    x.batch_seq < c.batch_seq
                })
            {
                ckpts.push(c.clone());
            }
        }
    }
    s.run_until(200 * MS, 100_000);
    let r0 = &s.replicas[0];
    let batches = (1..=r0.committed_seq())
        .map(|q| r0.batch(q).unwrap().clone())
        .collect();
    (batches, ckpts)
}

#[test]
fn snapshots_start_the_log_after_them_and_come_back_first() {
    let (batches, ckpts) = replica_run();
    assert!(
        batches.len() > 40 && ckpts.len() >= 3,
        "{} {}",
        batches.len(),
        ckpts.len()
    );
    let d = dir("snap");
    let root = [5; 32];
    let (mut s, _) = read(&d, root, 0).unwrap();
    let mut written = vec![];
    for b in &batches {
        s.append_batch(b).unwrap();
        if let Some(c) = ckpts.iter().find(|c| c.batch_seq == b.0.batch_seq) {
            s.write_snapshot(c).unwrap();
            written.push(c.batch_seq);
        }
    }
    s.sync().unwrap();
    let last = *written.last().unwrap();
    assert_eq!((s.snapshot_seq, s.log_base()), (last, last));
    assert_eq!(s.stored_seq(), batches.len() as u64);
    // Only the newest snapshots stay, and the log holds only the batches after the last one.
    let snaps: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("snapshot-") && n.ends_with(".bin"))
        .collect();
    assert_eq!(snaps.len(), ff_node::store::SNAPSHOTS_KEPT);
    let (s, seen) = read(&d, root, 0).unwrap();
    let mut want = vec![format!("s{last}")];
    want.extend((last + 1..=batches.len() as u64).map(|q| format!("b{q}")));
    assert_eq!(seen, want);
    assert_eq!(
        s.read_batches(1, u64::MAX, 1_000).unwrap(),
        batches[last as usize..].to_vec()
    );

    // The newest snapshot damaged: the older one is used, but the log starts after the newest,
    // so batches would be missing between them. The node refuses to start.
    let newest = d.join(format!("snapshot-{last:020}.bin"));
    let mut b = std::fs::read(&newest).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 1;
    std::fs::write(&newest, &b).unwrap();
    assert!(matches!(read(&d, root, 0), Err(StoreError::Gap { .. })));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn safety_state_survives_and_damage_is_refused() {
    use ff_node::codec::{decode_safety, encode_safety};
    use ff_replica::replica::SafetyState;
    let d = dir("safety");
    let (mut s, _) = read(&d, [5; 32], 0).unwrap();
    assert!(s.read_safety().unwrap().is_none());
    let (h, b, q) = batch(7);
    let st = SafetyState {
        epoch: 3,
        signed: vec![(0, 3, 7, h.hash()), (1, 3, 7, h.hash())],
        locked: Some((q, h, b)),
    };
    s.write_safety(&encode_safety(&st)).unwrap();
    let back = decode_safety(&s.read_safety().unwrap().unwrap()).unwrap();
    assert_eq!(back, st);
    // Rewritten whole each time.
    let st2 = SafetyState {
        epoch: 4,
        ..Default::default()
    };
    s.write_safety(&encode_safety(&st2)).unwrap();
    assert_eq!(
        decode_safety(&s.read_safety().unwrap().unwrap()).unwrap(),
        st2
    );
    let f = d.join("safety.bin");
    let mut bytes = std::fs::read(&f).unwrap();
    bytes[3] ^= 1;
    std::fs::write(&f, &bytes).unwrap();
    assert!(matches!(s.read_safety(), Err(StoreError::Corrupt { .. })));
    let _ = std::fs::remove_dir_all(&d);
}
// ff:synthetic-end

#[test]
fn background_snapshots_end_like_foreground_ones() {
    let (batches, ckpts) = replica_run();
    let d = dir("snap-bg");
    let root = [5; 32];
    let (mut s, _) = read(&d, root, 0).unwrap();
    let mut started = vec![];
    for b in &batches {
        // Batches keep arriving while a snapshot is written.
        s.append_batch(b).unwrap();
        s.sync().unwrap();
        s.poll_snapshot(false).unwrap();
        if let Some(c) = ckpts.iter().find(|c| c.batch_seq == b.0.batch_seq) {
            if !s.snapshot_in_flight() {
                s.start_snapshot(c);
                started.push(c.batch_seq);
            }
        }
    }
    assert!(s.poll_snapshot(true).unwrap() || !s.snapshot_in_flight());
    assert!(!s.snapshot_in_flight());
    let last = *started.last().unwrap();
    assert_eq!((s.snapshot_seq, s.log_base()), (last, last));
    assert_eq!(s.stored_seq(), batches.len() as u64);
    drop(s);
    let (s, seen) = read(&d, root, 0).unwrap();
    let mut want = vec![format!("s{last}")];
    want.extend((last + 1..=batches.len() as u64).map(|q| format!("b{q}")));
    assert_eq!(seen, want);
    assert_eq!(
        s.read_batches(1, u64::MAX, 1_000).unwrap(),
        batches[last as usize..].to_vec()
    );

    drop(s);
    let _ = std::fs::remove_dir_all(&d);

    // Dropping a store with a snapshot in flight waits for it: nothing writes afterwards, and
    // the directory can be removed at once.
    let d = dir("snap-bg-drop");
    let c = ckpts.last().unwrap();
    let (mut t, _) = read(&d, root, 0).unwrap();
    for b in &batches[..c.batch_seq as usize] {
        t.append_batch(b).unwrap();
    }
    t.start_snapshot(c);
    drop(t);
    let names: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        names
            .iter()
            .any(|n| n.starts_with("snapshot-") && n.ends_with(".bin")),
        "{names:?}"
    );
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
    std::fs::remove_dir_all(&d).unwrap();
}
