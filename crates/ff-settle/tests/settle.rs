//! ff-settle: window controller, chains, exit tree, window certificates, stitching, and the
//! golden vectors the settlement contract tests replay (`contracts/test/golden/settlement.json`).

use ff_accum::{Accumulator, Sha256Placeholder, Transition};
use ff_settle::chains::{deposit_next, forced_next, withdrawal_next, Deposit, Withdrawal};
use ff_settle::eth::{address_of, hex, Address};
use ff_settle::exit_tree::{self, leaf, nullifier, ExitEntry, ExitTree};
use ff_settle::pi::{sign_window, verify_cert, CertError, PublicInputs};
use ff_settle::stitch::{boundaries, merge, run_segments, CommitmentOnly, StitchError};
use ff_settle::window::{CloseReason, ParamError, WindowController, WindowParams};
use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

// ff:synthetic-begin: synthetic lab replica keys for tests and golden vectors only.
fn replica_secret(i: u8) -> [u8; 32] {
    Sha256::digest(format!("ff-synthetic-replica-key/{i}")).into()
}
// ff:synthetic-end

fn replica(i: u8) -> SigningKey {
    SigningKey::from_bytes(&replica_secret(i).into()).unwrap()
}

const MS: u64 = 1_000_000;
const S: u64 = 1_000_000_000;

fn params() -> WindowParams {
    WindowParams {
        n_max: 1_000,
        n_max_backlogged: 4_000,
        backlog_bound: 3,
        t_max_ns: 10 * S,
        a_max_ns: 60 * S,
        t_force_ns: 3_600 * S,
    }
}

#[test]
fn window_closes_on_count_time_and_forced_age() {
    let mut w = WindowController::new(params(), 1).unwrap();
    assert!(w.on_batch(1, 600, 0, None, 0).is_none());
    let c = w.on_batch(2, 500, MS, None, 0).unwrap();
    assert_eq!(
        (
            c.window_id,
            c.reason,
            c.transitions,
            c.first_batch_seq,
            c.last_batch_seq
        ),
        (1, CloseReason::Count, 1_100, 1, 2)
    );
    // Backlog above B raises N_max: 1,100 more transitions do not close the window.
    assert!(w.on_batch(3, 1_100, 2 * MS, None, 4).is_none());
    // T_max.
    assert!(w.on_tick(2 * MS + 10 * S - 1).is_none());
    assert_eq!(
        w.on_tick(2 * MS + 10 * S).unwrap().reason,
        CloseReason::Time
    );
    // A withdrawal enqueued long before the batch that carries it closes on A_max first.
    assert!(w.on_batch(4, 1, 100 * S, Some(41 * S), 0).is_none());
    assert_eq!(w.on_tick(101 * S).unwrap().reason, CloseReason::ForcedAge);
    // Nothing open: ticks do nothing.
    assert!(w.on_tick(10_000 * S).is_none());
}

#[test]
fn window_params_must_keep_a_max_well_below_t_force() {
    let mut p = params();
    p.a_max_ns = 2_000 * S;
    assert_eq!(
        WindowController::new(p, 1).unwrap_err(),
        ParamError::AMaxNotBelowTForce
    );
    let mut p = params();
    p.n_max_backlogged = 10;
    assert_eq!(
        WindowController::new(p, 1).unwrap_err(),
        ParamError::RaisedNMaxSmaller
    );
}

fn addr(i: u8) -> Address {
    [i; 20]
}

fn entries(n: u8) -> Vec<ExitEntry> {
    (0..n)
        .map(|i| ExitEntry {
            account: addr(0x10 + i),
            token: addr(0xa0 + i % 2),
            domain: (i % 2) as u32,
            available: 1_000 * (i as u128 + 1),
            locked: 7 * i as u128,
        })
        .collect()
}

#[test]
fn exit_proofs_verify_for_every_leaf_and_size() {
    for n in 1..=17u8 {
        let t = ExitTree::build(entries(n));
        for (i, e) in t.entries.iter().enumerate() {
            let p = t.proof(i);
            assert!(exit_tree::verify(&t.root(), leaf(e), &p), "n={n} i={i}");
            let mut bad = *e;
            bad.available += 1;
            assert!(!exit_tree::verify(&t.root(), leaf(&bad), &p));
        }
    }
    assert_ne!(
        nullifier(&addr(1), &addr(2), 0, 5),
        nullifier(&addr(1), &addr(2), 0, 6)
    );
}

fn pi_fixture() -> PublicInputs {
    PublicInputs {
        chain_id: 31337,
        verifier: addr(0xee),
        window_id: 3,
        first_batch_seq: 101,
        last_batch_seq: 164,
        sigma_prev: [1; 32],
        sigma_next: [2; 32],
        batch_chain_commitment: [3; 32],
        deposit_chain_head: [4; 32],
        withdrawal_chain_head: [5; 32],
        exit_root: [6; 32],
        domain_totals: vec![1_000_000, 42],
        forced_covered: [7; 32],
        forced_processed: 2,
    }
}

#[test]
fn window_certificate_needs_2f_plus_1_distinct_members() {
    let keys: Vec<SigningKey> = (0..4).map(replica).collect();
    let members: Vec<Address> = keys.iter().map(|k| address_of(k.verifying_key())).collect();
    let pi = pi_fixture();
    let sigs: Vec<[u8; 65]> = keys.iter().map(|k| sign_window(k, &pi)).collect();
    assert_eq!(verify_cert(&pi, &sigs[..3], &members, 1), Ok(3));
    assert_eq!(
        verify_cert(&pi, &sigs[..2], &members, 1),
        Err(CertError::QuorumNotMet { got: 2, need: 3 })
    );
    assert!(matches!(
        verify_cert(&pi, &[sigs[0], sigs[0], sigs[1]], &members, 1),
        Err(CertError::Duplicate(_))
    ));
    let stranger = SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
    assert!(matches!(
        verify_cert(
            &pi,
            &[sigs[0], sigs[1], sign_window(&stranger, &pi)],
            &members,
            1
        ),
        Err(CertError::NotMember(_))
    ));
    let mut other = pi.clone();
    other.batch_chain_commitment[0] ^= 1;
    assert!(verify_cert(&other, &sigs[..3], &members, 1).is_err());
}

fn transitions(n: u64) -> Vec<Transition> {
    (0..n)
        .map(|i| match i % 5 {
            0..=2 => Transition::Deposit {
                account: (i % 37) as u32,
                asset: (i % 3) as u8,
                amount: 100 + i,
            },
            3 => Transition::Withdraw {
                account: (i % 37) as u32,
                asset: (i % 3) as u8,
                amount: 10,
                nonce: 0,
            },
            _ => Transition::Noop,
        })
        .collect()
}

#[test]
fn stitching_matches_sequential_replay_and_rejects_bad_boundaries() {
    let start = Accumulator::new(Sha256Placeholder, 32, 32, [0u8; 32]);
    let ts = transitions(997);
    let mut seq = start.clone();
    for t in &ts {
        let _ = seq.apply(*t);
    }
    let snaps = boundaries(&start, &ts, 64);
    assert_eq!(snaps.len(), 16);
    for workers in [1, 2, 3, 8] {
        let claims = run_segments(&snaps, &ts, 64, workers, &CommitmentOnly);
        let m = merge(&claims).unwrap();
        assert_eq!(m.sigma_in, start.sigma());
        assert_eq!(m.sigma_out, seq.sigma());
        assert_eq!(m.count, 997);
    }
    let mut claims = run_segments(&snaps, &ts, 64, 4, &CommitmentOnly);
    claims[5].sigma_out[0] ^= 1;
    // Segment 5 (first 320) now ends at the wrong Σ; the merge tree catches it where its
    // subtree (256..384) meets the next one (384..).
    assert_eq!(
        merge(&claims).unwrap_err(),
        StitchError::BoundaryMismatch {
            left_first: 256,
            right_first: 384
        }
    );
    let mut claims = run_segments(&snaps, &ts, 64, 4, &CommitmentOnly);
    claims.remove(7);
    assert!(matches!(
        merge(&claims),
        Err(StitchError::Gap { .. }) | Err(StitchError::BoundaryMismatch { .. })
    ));
}

/// Writes (FF_WRITE_GOLDEN=1) or checks the vectors the Hardhat settlement tests replay.
#[test]
fn golden_settlement_vectors() {
    let keys: Vec<SigningKey> = (0..4).map(replica).collect();
    let pi = pi_fixture();
    let sigs: Vec<String> = keys.iter().map(|k| hex(&sign_window(k, &pi))).collect();
    let tree = ExitTree::build(entries(5));
    let dep = Deposit {
        id: 1,
        account: addr(0x21),
        token: addr(0xa0),
        domain: 0,
        amount: 5_000,
        register: None,
    };
    let mut sig = [0x3c; 64];
    sig[32..].fill(0x4d);
    let reg = Deposit::registration(2, addr(0x23), 77, sig);
    let wd = Withdrawal {
        account: addr(0x22),
        token: addr(0xa1),
        domain: 1,
        amount: 77,
    };
    let j = serde_json::json!({
        "_comment": "Generated by crates/ff-settle/tests/settle.rs (FF_WRITE_GOLDEN=1). Synthetic lab keys and data only; local chain use.",
        "replica_secrets": (0..4).map(|i| hex(&replica_secret(i))).collect::<Vec<_>>(),
        "replicas": keys.iter().map(|k| hex(&address_of(k.verifying_key()))).collect::<Vec<_>>(),
        "pi": {
            "chainId": pi.chain_id, "verifier": hex(&pi.verifier), "windowId": pi.window_id,
            "firstBatchSeq": pi.first_batch_seq, "lastBatchSeq": pi.last_batch_seq,
            "sigmaPrev": hex(&pi.sigma_prev), "sigmaNext": hex(&pi.sigma_next),
            "batchChainCommitment": hex(&pi.batch_chain_commitment),
            "depositChainHead": hex(&pi.deposit_chain_head), "withdrawalChainHead": hex(&pi.withdrawal_chain_head),
            "exitRoot": hex(&pi.exit_root), "domainTotals": pi.domain_totals.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
            "totalsHash": hex(&pi.totals_hash()),
            "forcedCovered": hex(&pi.forced_covered), "forcedProcessed": pi.forced_processed,
            "hash": hex(&pi.hash()),
            "sigs": sigs,
        },
        "exit": {
            "root": hex(&tree.root()),
            "entries": tree.entries.iter().enumerate().map(|(i, e)| serde_json::json!({
                "account": hex(&e.account), "asset": hex(&e.token), "domain": e.domain,
                "available": e.available.to_string(), "locked": e.locked.to_string(),
                "leaf": hex(&leaf(e)), "proof": tree.proof(i).iter().map(|p| hex(p)).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "nullifier": { "account": hex(&addr(0x10)), "asset": hex(&addr(0xa0)), "domain": 0, "epoch": 4,
                           "value": hex(&nullifier(&addr(0x10), &addr(0xa0), 0, 4)) },
        },
        "chains": {
            "deposit": { "id": dep.id, "account": hex(&dep.account), "token": hex(&dep.token), "domain": dep.domain,
                         "amount": dep.amount.to_string(), "head": hex(&deposit_next(&[0; 32], &dep)) },
            "registration": { "id": reg.id, "account": hex(&reg.account), "handle": 77, "r": hex(&sig[..32]), "s": hex(&sig[32..]),
                              "prev": hex(&deposit_next(&[0; 32], &dep)),
                              "head": hex(&deposit_next(&deposit_next(&[0; 32], &dep), &reg)) },
            "withdrawal": { "account": hex(&wd.account), "token": hex(&wd.token), "domain": wd.domain,
                            "amount": wd.amount.to_string(), "head": hex(&withdrawal_next(&[0; 32], &wd)) },
            "forced": { "digest": hex(&[8u8; 32]), "verdict": 1,
                        "head": hex(&forced_next(&[0; 32], &[8u8; 32], 1)) },
        },
    });
    let text = serde_json::to_string_pretty(&j).unwrap() + "\n";
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/test/golden/settlement.json"
    );
    if std::env::var_os("FF_WRITE_GOLDEN").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    let on_disk =
        std::fs::read_to_string(path).expect("golden present (run with FF_WRITE_GOLDEN=1)");
    assert_eq!(on_disk, text, "settlement golden drifted from ff-settle");
}

#[test]
fn incremental_exit_tree_matches_full_rebuild() {
    use ff_settle::exit_tree::{ExitEntry, ExitTree};
    // ff:synthetic-begin: synthetic accounts and balances.
    for n in [1usize, 2, 3, 7, 32, 33, 100] {
        let mut entries: Vec<ExitEntry> = (0..n)
            .map(|i| ExitEntry {
                account: [(i % 251) as u8 + 1; 20],
                token: [(i / 251) as u8 + 0x70; 20],
                domain: 1,
                available: i as u128 * 10,
                locked: 0,
            })
            .collect();
        let mut t = ExitTree::build(entries.clone());
        let mut x = 0x9e37_79b9_u64 ^ n as u64;
        for step in 0..200u64 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let i = (x >> 33) as usize % n;
            let (av, lk) = ((x >> 7) as u128 % 1_000_000, step as u128 % 3);
            let idx = t
                .find(&entries[i].account, &entries[i].token, 1)
                .expect("present");
            t.set_balance(idx, av, lk);
            entries[i].available = av;
            entries[i].locked = lk;
            assert_eq!(
                t.root(),
                ExitTree::build(entries.clone()).root(),
                "n={n} step={step}"
            );
        }
    }
    // ff:synthetic-end
}

#[test]
fn batched_exit_tree_update_matches_full_rebuild() {
    use ff_settle::exit_tree::{ExitEntry, ExitTree};
    // ff:synthetic-begin: synthetic accounts and balances.
    for n in [1usize, 2, 3, 7, 32, 33, 100, 1_000] {
        let mut entries: Vec<ExitEntry> = (0..n)
            .map(|i| ExitEntry {
                account: [(i % 251) as u8 + 1; 20],
                token: [(i / 251) as u8 + 0x70; 20],
                domain: 1,
                available: i as u128,
                locked: 0,
            })
            .collect();
        let mut t = ExitTree::build(entries.clone());
        let mut x = 0x5eed_u64 ^ n as u64;
        for step in 0..100u64 {
            let mut changes = Vec::new();
            for _ in 0..(step % 9) {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let i = (x >> 33) as usize % n;
                let (av, lk) = ((x >> 7) as u128 % 1_000, step as u128 % 2);
                let idx = t
                    .find(&entries[i].account, &entries[i].token, 1)
                    .expect("present");
                changes.push((idx, av, lk));
                entries[i].available = av;
                entries[i].locked = lk;
            }
            t.set_balances(&changes);
            assert_eq!(
                t.root(),
                ExitTree::build(entries.clone()).root(),
                "n={n} step={step}"
            );
        }
    }
    // ff:synthetic-end
}
