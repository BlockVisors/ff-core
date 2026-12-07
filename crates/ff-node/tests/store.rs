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
// ff:synthetic-end
