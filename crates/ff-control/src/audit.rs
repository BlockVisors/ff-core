//! Append-only, hash-chained audit log (Arch §6.12). Every control-plane action appends one
//! entry; `verify` recomputes the chain so any edit, deletion or reorder is detected.

use serde::Serialize;
use sha2::{Digest, Sha256};

pub const GENESIS: [u8; 32] = [0u8; 32];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub time_ns: u64,
    pub actor: String,
    pub action: String,
    pub detail: String,
    #[serde(serialize_with = "crate::hex32")]
    pub prev: [u8; 32],
    #[serde(serialize_with = "crate::hex32")]
    pub hash: [u8; 32],
}

fn entry_hash(
    prev: &[u8; 32],
    seq: u64,
    time_ns: u64,
    actor: &str,
    action: &str,
    detail: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ff-audit/v1");
    h.update(prev);
    h.update(seq.to_be_bytes());
    h.update(time_ns.to_be_bytes());
    for s in [actor, action, detail] {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    }
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditError {
    /// Entry at this index has the wrong sequence number.
    Seq(usize),
    /// Entry at this index does not link to the previous hash.
    Link(usize),
    /// Entry at this index does not hash to its stored hash.
    Hash(usize),
}

#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn head(&self) -> [u8; 32] {
        self.entries.last().map_or(GENESIS, |e| e.hash)
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn append(&mut self, time_ns: u64, actor: &str, action: &str, detail: &str) -> &AuditEntry {
        let prev = self.head();
        let seq = self.entries.len() as u64;
        let hash = entry_hash(&prev, seq, time_ns, actor, action, detail);
        self.entries.push(AuditEntry {
            seq,
            time_ns,
            actor: actor.into(),
            action: action.into(),
            detail: detail.into(),
            prev,
            hash,
        });
        self.entries.last().expect("just pushed")
    }

    /// Recompute the whole chain. An external verifier holding a trusted head can also compare
    /// `head()` against it to detect truncation.
    pub fn verify(entries: &[AuditEntry]) -> Result<[u8; 32], AuditError> {
        let mut prev = GENESIS;
        for (i, e) in entries.iter().enumerate() {
            if e.seq != i as u64 {
                return Err(AuditError::Seq(i));
            }
            if e.prev != prev {
                return Err(AuditError::Link(i));
            }
            if entry_hash(&e.prev, e.seq, e.time_ns, &e.actor, &e.action, &e.detail) != e.hash {
                return Err(AuditError::Hash(i));
            }
            prev = e.hash;
        }
        Ok(prev)
    }

    #[cfg(test)]
    pub(crate) fn entries_mut(&mut self) -> &mut Vec<AuditEntry> {
        &mut self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_edit_delete_and_reorder() {
        let mut log = AuditLog::default();
        for i in 0..5 {
            log.append(i, "alice", "test", &format!("n={i}"));
        }
        assert_eq!(AuditLog::verify(log.entries()), Ok(log.head()));

        let mut edited = log.clone();
        edited.entries_mut()[2].detail = "n=9".into();
        assert_eq!(AuditLog::verify(edited.entries()), Err(AuditError::Hash(2)));

        let mut deleted = log.clone();
        deleted.entries_mut().remove(1);
        assert_eq!(AuditLog::verify(deleted.entries()), Err(AuditError::Seq(1)));

        let mut swapped = log.clone();
        swapped.entries_mut().swap(1, 2);
        assert!(AuditLog::verify(swapped.entries()).is_err());

        // Truncation keeps a valid chain; it shows up as a head mismatch against a trusted head.
        let mut truncated = log.clone();
        truncated.entries_mut().pop();
        assert_ne!(AuditLog::verify(truncated.entries()).unwrap(), log.head());
    }
}
