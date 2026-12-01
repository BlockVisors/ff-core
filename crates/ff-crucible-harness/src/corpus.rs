//! Corpus records and the corpus Merkle root `C_v` (committed on-chain before use).
//! The synthetic corpus here is public test data; hidden segments and generators are `[TS]`.

use ff_wasm_runtime::SplitMix64;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusRecord {
    pub id: u64,
    pub t0_ns: u64,
    pub input: Vec<u8>,
    pub label: u8,
    pub critical: bool,
}

impl CorpusRecord {
    pub fn leaf(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update([0x00])
            .chain_update(self.id.to_be_bytes())
            .chain_update(self.t0_ns.to_be_bytes())
            .chain_update([self.label, self.critical as u8])
            .chain_update((self.input.len() as u32).to_be_bytes())
            .chain_update(&self.input)
            .finalize()
            .into()
    }
}

#[derive(Clone, Debug)]
pub struct Corpus {
    pub version: u32,
    pub seed: [u8; 32],
    pub records: Vec<CorpusRecord>,
    /// Segment layout over `records`, in order. Empty = one flat, unsegmented corpus (Phase 0
    /// synthetic corpus; its root is the flat record tree so Phase 0 evidence stays valid).
    pub segments: Vec<SegmentMeta>,
}

/// One corpus segment: a contiguous run of records. Hidden segments are `[TS]` content; only
/// their roots are public until they are retired and revealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentMeta {
    pub id: u32,
    pub len: u32,
    pub hidden: bool,
}

/// Sorted-pair node hash used for the segment tree (0x03 domain). Position-free, so a membership
/// proof is just the sibling list; the registry contract verifies the same way.
pub fn sorted_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (l, r) = if a <= b { (a, b) } else { (b, a) };
    Sha256::new()
        .chain_update([0x03])
        .chain_update(l)
        .chain_update(r)
        .finalize()
        .into()
}

/// Root over segment leaves with sorted-pair nodes; an odd node is promoted unchanged.
pub fn segment_tree_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest([0x02]).into();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| match c {
                [l, r] => sorted_pair(l, r),
                [x] => *x,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

/// Sibling list proving `leaves[idx]` is in [`segment_tree_root`]`(leaves)`.
pub fn segment_proof(leaves: &[[u8; 32]], mut idx: usize) -> Vec<[u8; 32]> {
    let mut proof = Vec::new();
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let sib = idx ^ 1;
        if sib < level.len() {
            proof.push(level[sib]);
        }
        level = level
            .chunks(2)
            .map(|c| match c {
                [l, r] => sorted_pair(l, r),
                [x] => *x,
                _ => unreachable!(),
            })
            .collect();
        idx /= 2;
    }
    proof
}

pub fn verify_segment_proof(leaf: [u8; 32], proof: &[[u8; 32]], root: [u8; 32]) -> bool {
    proof.iter().fold(leaf, |acc, s| sorted_pair(&acc, s)) == root
}

/// Binary Merkle root, domain-separated (0x00 leaf, 0x01 node), odd node promoted unchanged.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest([0x02]).into();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| match c {
                [l, r] => Sha256::new()
                    .chain_update([0x01])
                    .chain_update(l)
                    .chain_update(r)
                    .finalize()
                    .into(),
                [x] => *x,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

impl Corpus {
    /// `C_v`: the flat record tree for an unsegmented corpus, otherwise the segment tree over
    /// [`Corpus::segment_leaves`]. This is the root committed on-chain and bound in the payload.
    pub fn root(&self) -> [u8; 32] {
        if self.segments.is_empty() {
            return merkle_root(
                &self
                    .records
                    .iter()
                    .map(CorpusRecord::leaf)
                    .collect::<Vec<_>>(),
            );
        }
        segment_tree_root(&self.segment_leaves())
    }

    /// Records of each segment, in order. Panics if the layout does not cover `records` exactly.
    pub fn segment_records(&self) -> Vec<&[CorpusRecord]> {
        let mut out = Vec::with_capacity(self.segments.len());
        let mut i = 0usize;
        for s in &self.segments {
            out.push(&self.records[i..i + s.len as usize]);
            i += s.len as usize;
        }
        assert_eq!(
            i,
            self.records.len(),
            "segment layout must cover the corpus"
        );
        out
    }

    /// Segment leaf = H(0x04 ‖ segment id ‖ hidden ‖ record-tree root of the segment).
    pub fn segment_leaves(&self) -> Vec<[u8; 32]> {
        self.segments
            .iter()
            .zip(self.segment_records())
            .map(|(m, recs)| segment_leaf(m, recs))
            .collect()
    }

    /// The public segments only, as a corpus (developer sandbox input). Same version and seed.
    pub fn public_view(&self) -> Corpus {
        let mut records = Vec::new();
        let mut segments = Vec::new();
        for (m, recs) in self.segments.iter().zip(self.segment_records()) {
            if !m.hidden {
                records.extend_from_slice(recs);
                segments.push(*m);
            }
        }
        Corpus {
            version: self.version,
            seed: self.seed,
            records,
            segments,
        }
    }

    /// [`Corpus::synthetic`] cut into `n_segments` equal segments; every segment whose index is
    /// not a multiple of `public_every` is hidden. Records stay public test data either way: real
    /// hidden segments and their generators are `[TS]` and never in the repository.
    pub fn synthetic_segmented(
        version: u32,
        n_segments: u32,
        per_segment: u32,
        public_every: u32,
    ) -> Corpus {
        let mut c = Corpus::synthetic(version, n_segments as u64 * per_segment as u64);
        c.segments = (0..n_segments)
            .map(|id| SegmentMeta {
                id,
                len: per_segment,
                hidden: id % public_every.max(1) != 0,
            })
            .collect();
        c
    }

    /// Public synthetic corpus: 16-byte feature vectors; label = 1 if byte 0 > 127.
    /// Every 10th record is critical (a schema violation there fails the module).
    pub fn synthetic(version: u32, n: u64) -> Corpus {
        let seed = Sha256::digest(format!("ff-synthetic-corpus/v{version}")).into();
        let records = (0..n)
            .map(|id| {
                let mut rng = SplitMix64::seeded(&seed, id);
                let mut input = Vec::with_capacity(16);
                for _ in 0..2 {
                    input.extend_from_slice(&rng.next().to_le_bytes());
                }
                CorpusRecord {
                    id,
                    t0_ns: 1_700_000_000_000_000_000 + id * 1_000_000,
                    label: (input[0] > 127) as u8,
                    input,
                    critical: id % 10 == 0,
                }
            })
            .collect();
        Corpus {
            version,
            seed,
            records,
            segments: Vec::new(),
        }
    }
}

pub fn segment_leaf(m: &SegmentMeta, recs: &[CorpusRecord]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0x04])
        .chain_update(m.id.to_be_bytes())
        .chain_update([m.hidden as u8])
        .chain_update(merkle_root(
            &recs.iter().map(CorpusRecord::leaf).collect::<Vec<_>>(),
        ))
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_proofs_verify_for_every_leaf_and_size() {
        for n in 1..=13usize {
            let leaves: Vec<[u8; 32]> = (0..n as u8).map(|i| Sha256::digest([i]).into()).collect();
            let root = segment_tree_root(&leaves);
            for i in 0..n {
                let p = segment_proof(&leaves, i);
                assert!(verify_segment_proof(leaves[i], &p, root), "n={n} i={i}");
                let mut bad = leaves[i];
                bad[0] ^= 1;
                assert!(!verify_segment_proof(bad, &p, root));
            }
        }
    }

    #[test]
    fn unsegmented_root_is_the_phase0_flat_root() {
        let c = Corpus::synthetic(1, 50);
        let flat = merkle_root(&c.records.iter().map(CorpusRecord::leaf).collect::<Vec<_>>());
        assert_eq!(c.root(), flat);
    }
}
