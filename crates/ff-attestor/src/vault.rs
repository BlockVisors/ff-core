//! Hidden corpus segments at rest. Hidden segment records are `[TS]`: they are stored encrypted
//! (ChaCha20-Poly1305) and decrypted only on attestor hosts, which hold the corpus key in their
//! HSM. Public segments travel in clear so the developer sandbox can use them.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ff_crucible_harness::corpus::{Corpus, CorpusRecord, SegmentMeta};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub enum SegmentBody {
    Clear(Vec<CorpusRecord>),
    Sealed {
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    },
}

/// A corpus version as distributed to attestors and the portal.
#[derive(Clone, Debug)]
pub struct SealedCorpus {
    pub version: u32,
    pub seed: [u8; 32],
    pub root: [u8; 32],
    pub segments: Vec<(SegmentMeta, SegmentBody)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Wrong key or tampered ciphertext.
    Decrypt {
        segment: u32,
    },
    Malformed {
        segment: u32,
    },
    /// The opened corpus does not hash to the committed root.
    RootMismatch,
}

fn encode_records(rs: &[CorpusRecord]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&(rs.len() as u32).to_be_bytes());
    for r in rs {
        o.extend_from_slice(&r.id.to_be_bytes());
        o.extend_from_slice(&r.t0_ns.to_be_bytes());
        o.push(r.label);
        o.push(r.critical as u8);
        o.extend_from_slice(&(r.input.len() as u32).to_be_bytes());
        o.extend_from_slice(&r.input);
    }
    o
}

fn decode_records(b: &[u8]) -> Option<Vec<CorpusRecord>> {
    let mut i = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let s = b.get(i..i.checked_add(n)?)?;
        i += n;
        Some(s)
    };
    let n = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
    let mut out = Vec::with_capacity(n.min(1 << 20));
    for _ in 0..n {
        let id = u64::from_be_bytes(take(8)?.try_into().ok()?);
        let t0_ns = u64::from_be_bytes(take(8)?.try_into().ok()?);
        let label = take(1)?[0];
        let critical = take(1)?[0] != 0;
        let len = u32::from_be_bytes(take(4)?.try_into().ok()?) as usize;
        let input = take(len)?.to_vec();
        out.push(CorpusRecord {
            id,
            t0_ns,
            input,
            label,
            critical,
        });
    }
    if i != b.len() {
        return None;
    }
    Some(out)
}

fn nonce_for(version: u32, seg: u32) -> [u8; 12] {
    let d = Sha256::new()
        .chain_update(b"ff-corpus-nonce/v1")
        .chain_update(version.to_be_bytes())
        .chain_update(seg.to_be_bytes())
        .finalize();
    d[..12].try_into().expect("12 bytes")
}

fn aad(version: u32, m: &SegmentMeta) -> Vec<u8> {
    let mut a = b"ff-corpus-segment/v1".to_vec();
    a.extend_from_slice(&version.to_be_bytes());
    a.extend_from_slice(&m.id.to_be_bytes());
    a.extend_from_slice(&m.len.to_be_bytes());
    a
}

/// Seals every hidden segment. The nonce is unique per (version, segment) and the key is rotated
/// with each corpus version, so a nonce is never reused under one key.
pub fn seal(c: &Corpus, key: &[u8; 32]) -> SealedCorpus {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let segments = c
        .segments
        .iter()
        .zip(c.segment_records())
        .map(|(m, recs)| {
            let body = if m.hidden {
                let nonce = nonce_for(c.version, m.id);
                let ciphertext = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &encode_records(recs),
                            aad: &aad(c.version, m),
                        },
                    )
                    .expect("encrypt");
                SegmentBody::Sealed { nonce, ciphertext }
            } else {
                SegmentBody::Clear(recs.to_vec())
            };
            (*m, body)
        })
        .collect();
    SealedCorpus {
        version: c.version,
        seed: c.seed,
        root: c.root(),
        segments,
    }
}

impl SealedCorpus {
    /// Attestor-host only: decrypt and check the result against the committed root.
    pub fn open(&self, key: &[u8; 32]) -> Result<Corpus, VaultError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let mut records = Vec::new();
        let mut segments = Vec::new();
        for (m, body) in &self.segments {
            let recs = match body {
                SegmentBody::Clear(r) => r.clone(),
                SegmentBody::Sealed { nonce, ciphertext } => {
                    let pt = cipher
                        .decrypt(
                            Nonce::from_slice(nonce),
                            Payload {
                                msg: ciphertext,
                                aad: &aad(self.version, m),
                            },
                        )
                        .map_err(|_| VaultError::Decrypt { segment: m.id })?;
                    decode_records(&pt).ok_or(VaultError::Malformed { segment: m.id })?
                }
            };
            if recs.len() != m.len as usize {
                return Err(VaultError::Malformed { segment: m.id });
            }
            records.extend(recs);
            segments.push(*m);
        }
        let c = Corpus {
            version: self.version,
            seed: self.seed,
            records,
            segments,
        };
        if c.root() != self.root {
            return Err(VaultError::RootMismatch);
        }
        Ok(c)
    }

    /// Public segments only (portal / developer sandbox). Needs no key.
    pub fn public_view(&self) -> Corpus {
        let mut records = Vec::new();
        let mut segments = Vec::new();
        for (m, body) in &self.segments {
            if let SegmentBody::Clear(r) = body {
                records.extend_from_slice(r);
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

    pub fn hidden_count(&self) -> usize {
        self.segments.iter().filter(|(m, _)| m.hidden).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_wrong_key_fails_closed() {
        let c = Corpus::synthetic_segmented(3, 6, 20, 3);
        let k = [9u8; 32];
        let s = seal(&c, &k);
        assert_eq!(s.hidden_count(), 4);
        let o = s.open(&k).unwrap();
        assert_eq!(o.records, c.records);
        assert_eq!(o.root(), c.root());
        assert_eq!(
            s.open(&[8u8; 32]).unwrap_err(),
            VaultError::Decrypt { segment: 1 }
        );
        assert_eq!(s.public_view().records.len(), 40);
        // Tampered ciphertext.
        let mut t = s.clone();
        if let SegmentBody::Sealed { ciphertext, .. } = &mut t.segments[1].1 {
            ciphertext[0] ^= 1;
        }
        assert!(t.open(&k).is_err());
    }
}
