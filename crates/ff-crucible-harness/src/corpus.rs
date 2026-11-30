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
    pub fn root(&self) -> [u8; 32] {
        merkle_root(
            &self
                .records
                .iter()
                .map(CorpusRecord::leaf)
                .collect::<Vec<_>>(),
        )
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
        }
    }
}
