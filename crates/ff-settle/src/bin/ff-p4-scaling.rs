//! Phase 4 scaling probe: native segment replay across P workers (boundary vectors computed
//! sequentially first, then segments replayed in parallel and stitched).
//!
//! This measures the proof-system-independent part of the pipeline only. It is NOT the prover
//! scaling curve the Phase 4 gate asks for: that needs the folding scheme and compressor (A9).
//! Usage: `ff-p4-scaling [transitions] [segment]`. Prints JSON.

use ff_accum::{Accumulator, Sha256Placeholder, Transition};
use ff_settle::stitch::{boundaries, merge, run_segments, CommitmentOnly};
use std::time::Instant;

fn main() {
    let mut a = std::env::args().skip(1);
    let n: u64 = a.next().and_then(|s| s.parse().ok()).unwrap_or(40_000);
    let seg: usize = a.next().and_then(|s| s.parse().ok()).unwrap_or(500);
    let ts: Vec<Transition> = (0..n)
        .map(|i| match i % 4 {
            0..=2 => Transition::Deposit {
                account: (i % 4093) as u32,
                asset: (i % 3) as u8,
                amount: 100 + i,
            },
            _ => Transition::Noop,
        })
        .collect();
    let start = Accumulator::new(Sha256Placeholder, 32, 32, [0u8; 32]);
    let t = Instant::now();
    let snaps = boundaries(&start, &ts, seg);
    let boundary_ms = t.elapsed().as_millis();
    let cores = std::thread::available_parallelism()
        .map(|x| x.get())
        .unwrap_or(1);
    let mut rows = Vec::new();
    let mut base = 0u128;
    for p in [1usize, 2, 4, 8] {
        let t = Instant::now();
        let claims = run_segments(&snaps, &ts, seg, p, &CommitmentOnly);
        let m = merge(&claims).expect("stitch");
        let ms = t.elapsed().as_millis().max(1);
        if p == 1 {
            base = ms;
        }
        assert_eq!(m.count, n);
        rows.push(serde_json::json!({
            "workers": p, "ms": ms as u64,
            "speedup_permille": (base * 1000 / ms) as u64,
        }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "what": "native segment replay + stitch (not a prover)",
            "transitions": n, "segment": seg, "segments": snaps.len(),
            "host_cores": cores, "boundary_vectors_ms": boundary_ms as u64,
            "rows": rows,
        }))
        .expect("json")
    );
}
