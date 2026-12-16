//! The peer codec against real replica traffic and hand-built messages that use every field.
// ff:synthetic-begin (test keys and values)

use ed25519_dalek::SigningKey as EdKey;
use ff_book::governed::AccountProvision;
use ff_book::{AccountLimits, Engine, MarketCfg};
use ff_node::codec::{decode, encode, split_for_send, CodecError};
use ff_replica::bridge::{ForcedEntry, ForcedItem};
use ff_replica::config::SignedBookConfig;
use ff_replica::replica::Config;
use ff_replica::sim::Sim;
use ff_replica::{BatchBody, BatchHeader, CheckpointVote, Msg, Phase, Qc, Replica, Vote};
use ff_settle::chains::{Deposit, Registration};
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
    for a in 1..=8 {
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

fn request(trader: u32, nonce: u64, side: Side, px: u64) -> SignedRequest {
    let key = EdKey::from_bytes(&[trader as u8 + 100; 32]);
    SignedRequest::sign(
        Request {
            trader_handle: trader,
            nonce,
            market_id: 0,
            side,
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: px,
            qty: 1 + nonce % 7,
            client_ref: nonce,
            expires_at_ns: 30_000_000_000,
        },
        &key,
    )
}

/// Every message a 4-replica run sends, with a silent leader so view changes happen too.
fn corpus() -> (Vec<Msg>, ff_replica::replica::Checkpoint) {
    let keys: Vec<SigningKey> = (0..4u8)
        .map(|i| SigningKey::from_slice(&[i + 1; 32]).unwrap())
        .collect();
    let peers = keys.iter().map(|k| *k.verifying_key()).collect::<Vec<_>>();
    let reps = (0..4)
        .map(|i| {
            let mut r = Replica::new(
                i,
                Config {
                    n: 4,
                    batch_max: 16,
                    t_vc_ns: 20 * MS,
                    max_skew_ns: 50 * MS,
                    checkpoint_every: 5,
                    retain_batches: u64::MAX,
                },
                keys[i as usize].clone(),
                peers.clone(),
                engine(),
            );
            if i == 1 {
                r.behavior = ff_replica::replica::Behavior::Silent;
            }
            r
        })
        .collect();
    let mut s = Sim::new(reps, 7);
    s.recorded = Some(Vec::new());
    let mut nonce = [0u64; 9];
    for ms in 0..120u64 {
        for k in 0..4u32 {
            let t = 1 + (ms as u32 * 4 + k) % 8;
            let side = if k % 2 == 0 { Side::Buy } else { Side::Sell };
            let r = request(t, nonce[t as usize], side, 1_100 + (ms % 9));
            nonce[t as usize] += 1;
            for rep in s.replicas.iter_mut() {
                rep.submit(r);
            }
        }
        if ms == 60 {
            s.partitioned.insert(3);
        }
        if ms == 80 {
            s.partitioned.clear();
        }
        s.run_until((ms + 1) * MS, 100_000);
    }
    s.run_until(200 * MS, 100_000);
    let c = s.replicas[0]
        .stable_checkpoint
        .clone()
        .expect("a stable checkpoint");
    (s.recorded.take().unwrap(), c)
}

fn full_body() -> BatchBody {
    let ops = EdKey::from_bytes(&[200; 32]);
    let mut cfg = SignedBookConfig {
        proposal_id: 9,
        activate_at_batch: 3,
        provision: AccountProvision {
            tenant: 2,
            account: 11,
            limits: AccountLimits {
                max_order_qty: 5,
                max_notional: 6,
                max_open_orders: 7,
            },
            invite_key: [4; 32],
        },
        signatures: vec![],
    };
    use ed25519_dalek::Signer;
    cfg.signatures = vec![(0, ops.sign(&cfg.digest()).to_bytes()), (2, [9; 64])];
    BatchBody {
        requests: vec![
            request(1, 0, Side::Buy, 1_100),
            request(2, 0, Side::Sell, 1_101),
        ],
        skipped: vec![false, true],
        deposits: vec![
            Deposit {
                id: 1,
                account: [1; 20],
                token: [2; 20],
                domain: 1,
                amount: u128::MAX - 3,
                register: None,
            },
            Deposit {
                id: 2,
                account: [3; 20],
                token: [0; 20],
                domain: 0,
                amount: 0,
                register: Some(Registration {
                    handle: 11,
                    sig: [5; 64],
                }),
            },
        ],
        forced: vec![
            ForcedItem {
                entry: ForcedEntry {
                    index: 1,
                    digest: [6; 32],
                    kind: 3,
                    queued_at_ns: 77,
                },
                request: Some(request(3, 0, Side::Buy, 1_090)),
                verdict: 1,
            },
            ForcedItem {
                entry: ForcedEntry {
                    index: 2,
                    digest: [7; 32],
                    kind: 0,
                    queued_at_ns: 78,
                },
                request: None,
                verdict: 2,
            },
        ],
        config: vec![cfg],
    }
}

fn header() -> BatchHeader {
    BatchHeader {
        epoch: 4,
        batch_seq: 12,
        prev_header_hash: [1; 32],
        first_seq_no: 100,
        request_count: 2,
        batch_time_ns: 123_456_789,
        state_machine_version: 1,
        requests_hash: [2; 32],
        result_commitment: [3; 32],
        batch_chain_commitment: [4; 32],
        neighbor_refs: vec![[5; 32], [6; 32]],
    }
}

fn qc() -> Qc {
    let k = SigningKey::from_slice(&[1; 32]).unwrap();
    let v = Vote::sign(Phase::Commit, &header(), 0, &k);
    Qc {
        phase: Phase::Commit,
        epoch: 4,
        batch_seq: 12,
        header_hash: header().hash(),
        votes: vec![v.clone(), Vote { voter: 2, ..v }],
    }
}

fn hand_built() -> Vec<Msg> {
    vec![
        Msg::Propose {
            header: header(),
            body: full_body(),
        },
        Msg::ViewChange {
            from: 2,
            new_epoch: 5,
            locked: Some((qc(), header(), full_body())),
            committed_seq: 11,
        },
        Msg::ViewChange {
            from: 3,
            new_epoch: 5,
            locked: None,
            committed_seq: 0,
        },
        Msg::NewView {
            epoch: 5,
            high_qc: Some(qc()),
        },
        Msg::NewView {
            epoch: 6,
            high_qc: None,
        },
        Msg::Fault {
            from: 1,
            epoch: 4,
            batch_seq: 12,
            reason: "result commitment differs — ünïcode".into(),
        },
        Msg::Checkpoint(CheckpointVote::sign(
            25,
            [8; 32],
            3,
            &SigningKey::from_slice(&[4; 32]).unwrap(),
        )),
        Msg::SyncRequest {
            from: 0,
            have_seq: 3,
        },
        Msg::SyncResponse {
            batches: vec![(header(), full_body(), qc()); 3],
        },
        Msg::Forward {
            from: 2,
            requests: full_body().requests,
        },
    ]
}

/// Equal when the encodings and the debug renderings (every field) agree.
fn round_trips(m: &Msg) {
    let b = encode(m);
    let d = decode(&b).unwrap_or_else(|e| panic!("{e:?} for {m:?}"));
    assert_eq!(encode(&d), b);
    assert_eq!(format!("{d:?}"), format!("{m:?}"));
}

#[test]
fn every_message_of_a_replica_run_round_trips() {
    let (c, _) = corpus();
    let kinds = |f: fn(&Msg) -> bool| c.iter().filter(|m| f(m)).count();
    assert!(kinds(|m| matches!(m, Msg::Propose { .. })) > 20);
    assert!(kinds(|m| matches!(m, Msg::Vote(_))) > 100);
    assert!(kinds(|m| matches!(m, Msg::CommitQc(_))) > 20);
    assert!(kinds(|m| matches!(m, Msg::ViewChange { .. })) > 0);
    assert!(kinds(|m| matches!(m, Msg::Checkpoint(_))) > 0);
    assert!(kinds(|m| matches!(m, Msg::SyncResponse { .. })) > 0);
    for m in &c {
        round_trips(m);
    }
    for m in hand_built() {
        round_trips(&m);
    }
}

#[test]
fn malformed_frames_are_refused_without_panicking() {
    for m in hand_built() {
        let b = encode(&m);
        for cut in 0..b.len() {
            assert!(decode(&b[..cut]).is_err(), "prefix {cut} of {m:?}");
        }
        let mut t = b.clone();
        t.push(0);
        assert_eq!(decode(&t).unwrap_err(), CodecError::Trailing(1));
        // Flipping any byte either fails to decode or decodes to a different message; it never
        // panics.
        for i in 0..b.len() {
            let mut f = b.clone();
            f[i] ^= 0x80;
            if let Ok(d) = decode(&f) {
                assert_ne!(encode(&d), b);
            }
        }
    }
    assert_eq!(decode(&[42]).unwrap_err(), CodecError::BadTag(42));
    // A count far beyond the frame is refused before anything is allocated.
    let mut b = vec![9];
    b.extend(u32::MAX.to_be_bytes());
    assert!(matches!(decode(&b), Err(CodecError::TooLong(_))));
    // A forward carrying more requests than a leader takes from one is refused whole.
    let r = full_body().requests[0];
    let big = Msg::Forward {
        from: 1,
        requests: vec![r; ff_replica::replica::FORWARD_MAX + 1],
    };
    assert_eq!(
        decode(&encode(&big)).unwrap_err(),
        CodecError::TooLong("forwarded requests")
    );
}

#[test]
fn long_sync_responses_go_out_in_ordered_frames() {
    let batches = vec![(header(), full_body(), qc()); 150];
    let parts = split_for_send(Msg::SyncResponse {
        batches: batches.clone(),
    });
    assert_eq!(parts.len(), 3);
    let mut got = Vec::new();
    for p in parts {
        let Msg::SyncResponse { batches } = decode(&encode(&p)).unwrap() else {
            panic!("not a sync response")
        };
        assert!(batches.len() <= 64);
        got.extend(batches);
    }
    assert_eq!(got, batches);
}

#[test]
fn checkpoints_travel_whole_and_damage_is_refused() {
    use ff_node::codec::{decode_wire, encode_wire, Wire};
    let (_, c) = corpus();
    let b = encode_wire(&Wire::Checkpoint(Box::new(c.clone())));
    let Ok(Wire::Checkpoint(d)) = decode_wire(&b) else {
        panic!("not a checkpoint")
    };
    assert_eq!((d.batch_seq, d.state_root), (c.batch_seq, c.state_root));
    assert_eq!(d.encode(), c.encode());
    // A truncated or bit-flipped checkpoint never decodes into one that claims the same root
    // with a different book (decode checks the book against the root).
    let step = (b.len() / 500).max(1);
    for i in (1..b.len()).step_by(step) {
        assert!(decode_wire(&b[..i]).is_err());
        let mut f = b.clone();
        f[i] ^= 0x40;
        if let Ok(Wire::Checkpoint(x)) = decode_wire(&f) {
            assert_ne!(x.encode(), c.encode());
        }
    }
}

#[test]
fn window_asks_and_signatures_round_trip_and_damage_is_refused() {
    use ff_node::codec::{decode_wire, encode_wire, Wire};
    let pi = ff_settle::pi::PublicInputs {
        chain_id: 31_337,
        verifier: [7; 20],
        window_id: 3,
        first_batch_seq: 41,
        last_batch_seq: 97,
        sigma_prev: [1; 32],
        sigma_next: [2; 32],
        batch_chain_commitment: [3; 32],
        deposit_chain_head: [4; 32],
        withdrawal_chain_head: [5; 32],
        exit_root: [6; 32],
        domain_totals: vec![4_000, u128::MAX],
        forced_covered: [8; 32],
        forced_processed: 2,
    };
    let b = encode_wire(&Wire::WindowAsk(Box::new(pi.clone())));
    let Ok(Wire::WindowAsk(d)) = decode_wire(&b) else {
        panic!("not a window ask")
    };
    assert_eq!(*d, pi);
    let s = encode_wire(&Wire::WindowSig {
        window_id: 3,
        pi_hash: pi.hash(),
        sig: [9; 65],
    });
    let Ok(Wire::WindowSig {
        window_id,
        pi_hash,
        sig,
    }) = decode_wire(&s)
    else {
        panic!("not a window signature")
    };
    assert_eq!((window_id, pi_hash, sig), (3, pi.hash(), [9; 65]));
    for f in [&b, &s] {
        for i in 1..f.len() {
            assert!(decode_wire(&f[..i]).is_err(), "truncated at {i}");
        }
        let mut long = f.to_vec();
        long.push(0);
        assert!(decode_wire(&long).is_err(), "trailing byte");
    }
    // A forged totals count cannot drive an allocation past the frame.
    let mut forged = b.clone();
    let at = b.len() - 4 - 2 * 16;
    forged[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(decode_wire(&forged).is_err());
}
// ff:synthetic-end

/// Every replica message reaches the peer as itself through the link's framing
/// (`encode_wire`/`decode_wire`), not only through `encode`/`decode`. A forward once shared its
/// tag with checkpoints: it decoded as a bad checkpoint and closed the link.
#[test]
fn every_message_round_trips_through_the_wire_framing() {
    use ff_node::codec::{decode_wire, encode_wire, Wire};
    let (c, _) = corpus();
    let mut all = c;
    all.extend(hand_built());
    assert!(all.iter().any(|m| matches!(m, Msg::Forward { .. })));
    for m in all {
        let b = encode_wire(&Wire::Msg(m.clone()));
        match decode_wire(&b) {
            Ok(Wire::Msg(d)) => assert_eq!(format!("{d:?}"), format!("{m:?}")),
            Ok(_) => panic!("{m:?} came back as another kind of frame"),
            Err(e) => panic!("{m:?} was refused: {e:?}"),
        }
    }
}
