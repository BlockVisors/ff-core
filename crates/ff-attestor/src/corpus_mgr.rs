//! Corpus commit-reveal (Arch §6.7).
//!
//! * A version's root `C_v` is committed on-chain BEFORE any attestation uses it.
//! * Every rotation replaces a fraction of the hidden segments with fresh ones (new version).
//! * A retired hidden segment may be revealed, with a membership proof against `C_v`, only after
//!   the last credential attested under `C_v` has expired. The registry enforces the same rule.
//!
//! Which segments rotate is chosen deterministically from the version seed. The rotation fraction
//! and interval are operating policy; the hidden-segment generators are `[TS]` and are passed in.

use crate::sig::hex;
use ff_crucible_harness::corpus::{segment_proof, Corpus, CorpusRecord, SegmentMeta};
use ff_wasm_runtime::SplitMix64;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// What goes on-chain in `commitCorpus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub version: u32,
    pub root: [u8; 32],
    pub reveal_not_before: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevealBundle {
    pub version: u32,
    pub root: [u8; 32],
    pub segment_ids: Vec<u32>,
    pub leaves: Vec<[u8; 32]>,
    pub proofs: Vec<Vec<[u8; 32]>>,
    /// The revealed records, published off-chain; anyone can recompute each leaf from them.
    pub records: Vec<Vec<CorpusRecord>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RevealError {
    UnknownVersion(u32),
    /// A credential attested under this version is still unexpired (or the floor is not reached).
    TooEarly {
        not_before: u64,
    },
    /// Only retired hidden segments are revealed; live hidden segments stay sealed.
    NotRetired(u32),
}

#[derive(Default)]
pub struct CorpusManager {
    versions: BTreeMap<u32, Corpus>,
    commitments: BTreeMap<u32, Commitment>,
    /// Latest credential expiry seen per version (fed by the issuance path).
    last_expiry: BTreeMap<u32, u64>,
    /// Segment ids retired when moving from version v to v+1.
    retired: BTreeMap<u32, Vec<u32>>,
}

impl CorpusManager {
    pub fn commit(&mut self, c: Corpus, reveal_not_before: u64) -> Commitment {
        let cm = Commitment {
            version: c.version,
            root: c.root(),
            reveal_not_before,
        };
        self.commitments.insert(c.version, cm.clone());
        self.versions.insert(c.version, c);
        cm
    }

    pub fn corpus(&self, v: u32) -> Option<&Corpus> {
        self.versions.get(&v)
    }

    pub fn commitment(&self, v: u32) -> Option<&Commitment> {
        self.commitments.get(&v)
    }

    pub fn note_credential(&mut self, version: u32, expiry: u64) {
        let e = self.last_expiry.entry(version).or_insert(0);
        *e = (*e).max(expiry);
    }

    /// Earliest time a retired segment of `v` may be revealed.
    pub fn reveal_floor(&self, v: u32) -> Option<u64> {
        let c = self.commitments.get(&v)?;
        Some(
            c.reveal_not_before
                .max(self.last_expiry.get(&v).copied().unwrap_or(0)),
        )
    }

    /// Builds version `prev.version + 1` by replacing `rotate_permille`‰ of the hidden segments
    /// (at least one) with `fresh` segments produced by the caller's generator.
    /// `fresh(id, len)` must return exactly `len` records.
    pub fn rotate(
        &mut self,
        prev_version: u32,
        rotate_permille: u32,
        mut fresh: impl FnMut(u32, u32) -> Vec<CorpusRecord>,
    ) -> Option<Corpus> {
        let prev = self.versions.get(&prev_version)?.clone();
        let hidden: Vec<usize> = prev
            .segments
            .iter()
            .enumerate()
            .filter(|(_, m)| m.hidden)
            .map(|(i, _)| i)
            .collect();
        let k = ((hidden.len() as u64 * rotate_permille as u64) / 1000).max(1) as usize;
        let k = k.min(hidden.len());
        // Deterministic choice: Fisher-Yates over the hidden indices, seeded from the version.
        let seed: [u8; 32] = Sha256::new()
            .chain_update(b"ff-corpus-rotation/v1")
            .chain_update(prev.seed)
            .chain_update(prev_version.to_be_bytes())
            .finalize()
            .into();
        let mut rng = SplitMix64::seeded(&seed, 0);
        let mut pick = hidden.clone();
        for i in (1..pick.len()).rev() {
            let j = (rng.next() % (i as u64 + 1)) as usize;
            pick.swap(i, j);
        }
        let mut chosen: Vec<usize> = pick[..k].to_vec();
        chosen.sort_unstable();

        let next_id = prev.segments.iter().map(|m| m.id).max().unwrap_or(0) + 1;
        let mut records = Vec::new();
        let mut segments = Vec::new();
        let mut retired = Vec::new();
        let mut new_id = next_id;
        for (i, (m, recs)) in prev.segments.iter().zip(prev.segment_records()).enumerate() {
            if chosen.contains(&i) {
                retired.push(m.id);
                let r = fresh(new_id, m.len);
                assert_eq!(r.len(), m.len as usize, "generator must fill the segment");
                records.extend(r);
                segments.push(SegmentMeta {
                    id: new_id,
                    len: m.len,
                    hidden: true,
                });
                new_id += 1;
            } else {
                records.extend_from_slice(recs);
                segments.push(*m);
            }
        }
        self.retired.insert(prev_version, retired);
        Some(Corpus {
            version: prev_version + 1,
            seed: Sha256::new()
                .chain_update(prev.seed)
                .chain_update(b"next")
                .finalize()
                .into(),
            records,
            segments,
        })
    }

    pub fn retired(&self, v: u32) -> &[u32] {
        self.retired.get(&v).map(|x| x.as_slice()).unwrap_or(&[])
    }

    /// Reveal bundle for retired hidden segments of version `v`, if allowed at `now`.
    pub fn reveal(
        &self,
        v: u32,
        segment_ids: &[u32],
        now: u64,
    ) -> Result<RevealBundle, RevealError> {
        let c = self
            .versions
            .get(&v)
            .ok_or(RevealError::UnknownVersion(v))?;
        let floor = self.reveal_floor(v).ok_or(RevealError::UnknownVersion(v))?;
        if now < floor {
            return Err(RevealError::TooEarly { not_before: floor });
        }
        let retired = self.retired(v);
        let leaves_all = c.segment_leaves();
        let recs_all = c.segment_records();
        let mut b = RevealBundle {
            version: v,
            root: c.root(),
            segment_ids: Vec::new(),
            leaves: Vec::new(),
            proofs: Vec::new(),
            records: Vec::new(),
        };
        for id in segment_ids {
            if !retired.contains(id) {
                return Err(RevealError::NotRetired(*id));
            }
            let idx = c
                .segments
                .iter()
                .position(|m| m.id == *id)
                .ok_or(RevealError::NotRetired(*id))?;
            b.segment_ids.push(*id);
            b.leaves.push(leaves_all[idx]);
            b.proofs.push(segment_proof(&leaves_all, idx));
            b.records.push(recs_all[idx].to_vec());
        }
        Ok(b)
    }
}

impl RevealBundle {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "version": self.version,
            "root": hex(&self.root),
            "segment_ids": self.segment_ids,
            "leaves": self.leaves.iter().map(|l| hex(l)).collect::<Vec<_>>(),
            "proofs": self.proofs.iter().map(|p| p.iter().map(|x| hex(x)).collect::<Vec<_>>()).collect::<Vec<_>>(),
        })
    }
}
