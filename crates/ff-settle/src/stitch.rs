//! Window segmentation and stitching (Arch §6.9 pipeline), proof-system independent.
//!
//! A window's transitions are cut into segments of S. Boundary state vectors are computed
//! natively (sequential replay on the native accumulator), then P workers process segments in
//! parallel from their boundary snapshots, and a pairwise merge tree checks that each segment's
//! output Σ equals the next segment's input Σ.
//!
//! What the workers produce here is a [`Claim`] (Σ_in, Σ_out, transitions digest), NOT a proof.
//! The folding scheme and compressor plug in at [`SegmentProver`] once the cryptographer fixes
//! the scheme (A9). Until then nothing in this module may be described as proving anything.

use ff_accum::{Accumulator, Transition, TreeHasher};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub first: u64,
    pub count: u64,
    pub sigma_in: [u8; 32],
    pub sigma_out: [u8; 32],
    pub digest: [u8; 32],
}

/// Plug-in point for the real step prover / folding worker.
pub trait SegmentProver: Sync {
    fn segment(
        &self,
        first: u64,
        sigma_in: [u8; 32],
        sigma_out: [u8; 32],
        digest: [u8; 32],
    ) -> Claim {
        Claim {
            first,
            count: 0,
            sigma_in,
            sigma_out,
            digest,
        }
    }
}

/// Placeholder that only carries commitments. Not a proof system.
pub struct CommitmentOnly;
impl SegmentProver for CommitmentOnly {}

#[derive(Debug, PartialEq, Eq)]
pub enum StitchError {
    BoundaryMismatch { left_first: u64, right_first: u64 },
    Gap { left_end: u64, right_first: u64 },
    Empty,
}

fn tdigest(acc: [u8; 32], t: &Transition) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"ff-transition-digest/placeholder")
        .chain_update(acc)
        .chain_update(format!("{t:?}").as_bytes())
        .finalize()
        .into()
}

/// Sequential native replay recording a snapshot at every segment boundary.
pub fn boundaries<H: TreeHasher>(
    start: &Accumulator<H>,
    ts: &[Transition],
    seg: usize,
) -> Vec<Accumulator<H>> {
    let mut acc = start.clone();
    let mut out = Vec::new();
    for (i, t) in ts.iter().enumerate() {
        if i % seg == 0 {
            out.push(acc.clone());
        }
        let _ = acc.apply(*t); // rejected transitions leave state unchanged, as in execution
    }
    out
}

/// Processes every segment from its boundary snapshot on `workers` threads.
pub fn run_segments<H: TreeHasher + Send + Sync>(
    snaps: &[Accumulator<H>],
    ts: &[Transition],
    seg: usize,
    workers: usize,
    prover: &dyn SegmentProver,
) -> Vec<Claim> {
    let n = snaps.len();
    let mut out: Vec<Option<Claim>> = vec![None; n];
    let chunk = n.div_ceil(workers.max(1)).max(1);
    std::thread::scope(|s| {
        for (ci, slot) in out.chunks_mut(chunk).enumerate() {
            s.spawn(move || {
                for (k, o) in slot.iter_mut().enumerate() {
                    let i = ci * chunk + k;
                    let mut acc = snaps[i].clone();
                    let sigma_in = acc.sigma();
                    let lo = i * seg;
                    let hi = (lo + seg).min(ts.len());
                    let mut d = [0u8; 32];
                    for t in &ts[lo..hi] {
                        let _ = acc.apply(*t);
                        d = tdigest(d, t);
                    }
                    let mut c = prover.segment(lo as u64, sigma_in, acc.sigma(), d);
                    c.count = (hi - lo) as u64;
                    *o = Some(c);
                }
            });
        }
    });
    out.into_iter().map(|c| c.expect("segment ran")).collect()
}

/// Pairwise merge tree. Fails on the first boundary whose Σ does not match.
pub fn merge(claims: &[Claim]) -> Result<Claim, StitchError> {
    if claims.is_empty() {
        return Err(StitchError::Empty);
    }
    let mut level = claims.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for c in level.chunks(2) {
            match c {
                [l, r] => {
                    if l.first + l.count != r.first {
                        return Err(StitchError::Gap {
                            left_end: l.first + l.count,
                            right_first: r.first,
                        });
                    }
                    if l.sigma_out != r.sigma_in {
                        return Err(StitchError::BoundaryMismatch {
                            left_first: l.first,
                            right_first: r.first,
                        });
                    }
                    next.push(Claim {
                        first: l.first,
                        count: l.count + r.count,
                        sigma_in: l.sigma_in,
                        sigma_out: r.sigma_out,
                        digest: Sha256::new()
                            .chain_update(b"ff-merge")
                            .chain_update(l.digest)
                            .chain_update(r.digest)
                            .finalize()
                            .into(),
                    });
                }
                [x] => next.push(x.clone()),
                _ => unreachable!(),
            }
        }
        level = next;
    }
    Ok(level.remove(0))
}
