//! Cost of keeping the exit root current per batch: full rebuild vs incremental update of the
//! touched leaves, at pilot-scale account counts. Dev-VM timings, not reference hardware (A13).
//!
//! `cargo run --release -p ff-settle --example exit_tree_update -- [entries] [touched]`

use ff_settle::exit_tree::{ExitEntry, ExitTree};
use std::time::Instant;

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let n = args.first().copied().unwrap_or(200_000);
    let touched = args.get(1).copied().unwrap_or(64);
    // ff:synthetic-begin: synthetic accounts and balances.
    let entries: Vec<ExitEntry> = (0..n as u64)
        .map(|i| {
            let mut account = [0u8; 20];
            account[12..].copy_from_slice(&i.to_be_bytes());
            ExitEntry {
                account,
                token: [0x70; 20],
                domain: 1,
                available: u128::from(i) * 7,
                locked: 0,
            }
        })
        .collect();
    // ff:synthetic-end
    let t = Instant::now();
    let mut tree = ExitTree::build(entries);
    let full_us = t.elapsed().as_micros();
    let rounds = 1_000u64;
    let t = Instant::now();
    let mut x = 0x5eed_u64;
    for r in 0..rounds {
        for _ in 0..touched {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let idx = (x >> 33) as usize % n;
            tree.set_balance(idx, u128::from(r) + 1, 0);
        }
        std::hint::black_box(tree.root());
    }
    let per_batch_ns = t.elapsed().as_nanos() / u128::from(rounds);
    println!(
        "entries {n}: full rebuild {full_us} µs; incremental, {touched} touched leaves per batch: {per_batch_ns} ns per batch"
    );
}
