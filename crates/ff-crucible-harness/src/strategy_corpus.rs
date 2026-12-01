//! Synthetic corpus for strategy-interface modules (public test data; real hidden segments and
//! generators are `[TS]`). Each record's input is a `StrategyCtx` with a 32-byte book view
//! (best bid px/qty, best ask px/qty, little-endian) and a 32-byte position view.
//! Assertion categories: replay-like books, synthetic shocks (very wide or crossed-to-touch
//! spreads), one-sided books, and malformed contexts (critical: the module must not trap).

use crate::corpus::{Corpus, CorpusRecord, SegmentMeta};
use crate::strategy_label::{ANY, NO_ORDERS, SOME_ORDERS};
use ff_wasm_runtime::{SplitMix64, StrategyCtx};
use sha2::{Digest, Sha256};

/// Spread distribution: `tail_permille`‰ of books get a shock spread of up to `shock_max` ticks.
#[derive(Clone, Copy, Debug)]
pub struct SpreadMix {
    pub tail_permille: u64,
    pub shock_max: u64,
}

pub const CORPUS_MIX: SpreadMix = SpreadMix {
    tail_permille: 50,
    shock_max: 255,
};

pub fn book_bytes(bid: u64, bq: u64, ask: u64, aq: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    for x in [bid, bq, ask, aq] {
        b.extend_from_slice(&x.to_le_bytes());
    }
    b
}

/// One synthetic event context and its label for the reference expectations.
pub fn event(rng: &mut SplitMix64, mix: SpreadMix) -> (Vec<u8>, u8, bool) {
    let roll = rng.next() % 1000;
    if roll < 10 {
        // Malformed context: random bytes.
        let n = (rng.next() % 40) as usize;
        let junk: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        return (junk, NO_ORDERS, true);
    }
    let bid = 1_000 + rng.next() % 100;
    let gap = if roll < 10 + mix.tail_permille {
        1 + rng.next() % mix.shock_max
    } else {
        1 + rng.next() % 12
    };
    let one_sided = roll >= 990;
    let ask = if one_sided { 0 } else { bid + gap };
    let ctx = StrategyCtx {
        book: book_bytes(bid, 1 + rng.next() % 50, ask, 1 + rng.next() % 50),
        position: vec![0u8; 32],
        params: vec![],
        judgments: vec![],
    };
    let label = if one_sided {
        NO_ORDERS
    } else if gap > 2 {
        SOME_ORDERS
    } else {
        ANY
    };
    (ctx.encode(), label, one_sided)
}

pub fn synthetic_strategy(
    version: u32,
    n_segments: u32,
    per_segment: u32,
    public_every: u32,
    mix: SpreadMix,
) -> Corpus {
    let seed: [u8; 32] = Sha256::digest(format!("ff-synthetic-strategy-corpus/v{version}")).into();
    let mut rng = SplitMix64::seeded(&seed, u64::MAX);
    let n = n_segments as u64 * per_segment as u64;
    let records = (0..n)
        .map(|id| {
            let (input, label, critical) = event(&mut rng, mix);
            CorpusRecord {
                id,
                t0_ns: 1_793_000_000_000_000_000 + id * 250_000,
                input,
                label,
                critical,
            }
        })
        .collect();
    Corpus {
        version,
        seed,
        records,
        segments: (0..n_segments)
            .map(|id| SegmentMeta {
                id,
                len: per_segment,
                hidden: id % public_every.max(1) != 0,
            })
            .collect(),
    }
}
