//! Governed book configuration through the replicated path (Arch §6.12). A change approved in
//! the control plane by `threshold` distinct ops keys becomes a signed record. Operators hand it
//! to every replica ([`crate::Replica::offer_config`]), and it reaches the book inside a batch:
//!
//! * A leader puts held records whose activation batch has come (`activate_at_batch` at most
//!   the batch's sequence number) into the batch body, by proposal id, at most
//!   [`MAX_CONFIG_PER_BATCH`] per batch.
//! * A follower refuses a body whose records are not signed by the threshold of its ops keys,
//!   are not yet due, were consumed before, repeat, or are out of order. It also refuses a body
//!   that leaves out a record it holds once that record is [`CONFIG_GRACE_BATCHES`] past its
//!   activation and the body has room, so a leader cannot hold a change back for long.
//! * Execution applies records first, before deposits: each provisioning record is consumed
//!   once ([`ff_book::Engine::provision`]), journaled like every other write.
//!
//! A replica without ops keys never proposes records and refuses bodies that carry any.

use ed25519_dalek::{Signature, VerifyingKey};
use ff_book::governed::{proposal_digest, AccountProvision};
use ff_book::Engine;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Most records one batch carries.
pub const MAX_CONFIG_PER_BATCH: usize = 4;
/// Most records a replica holds before they are consumed.
pub const CONFIG_HELD_MAX: usize = 256;
/// A held record this many batches past its activation must be in any body with room.
pub const CONFIG_GRACE_BATCHES: u64 = 16;

/// An approved provisioning record with its ops-key signatures: (ops key index, signature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBookConfig {
    pub proposal_id: u64,
    pub activate_at_batch: u64,
    pub provision: AccountProvision,
    pub signatures: Vec<(u8, [u8; 64])>,
}

impl SignedBookConfig {
    /// The digest the ops keys signed (the control plane's proposal digest).
    pub fn digest(&self) -> [u8; 32] {
        proposal_digest(self.proposal_id, self.activate_at_batch, &self.provision)
    }

    /// Whether at least `ops.threshold` distinct ops keys signed the digest (and no signature
    /// is bad or names an unknown key).
    pub fn verify(&self, ops: &OpsKeys) -> bool {
        let d = self.digest();
        let mut seen = Vec::with_capacity(self.signatures.len());
        for (i, sig) in &self.signatures {
            if seen.contains(i) {
                return false;
            }
            seen.push(*i);
            let Some(k) = ops.keys.get(*i as usize) else {
                return false;
            };
            if k.verify_strict(&d, &Signature::from_bytes(sig)).is_err() {
                return false;
            }
        }
        seen.len() >= ops.threshold
    }

    /// Hash of the whole record as a batch carries it (signatures included).
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.digest());
        for (i, s) in &self.signatures {
            h.update([*i]);
            h.update(s);
        }
        h.finalize().into()
    }

    /// Applies the record to the book (consumed once; see [`Engine::provision`]).
    pub fn apply(&self, engine: &mut Engine) {
        let p = &self.provision;
        let _ = engine.provision(self.proposal_id, p.account, p.limits, p.invite_key);
    }
}

/// The ops keys a replica checks records against, and how many must sign.
#[derive(Clone, Debug)]
pub struct OpsKeys {
    pub keys: Vec<VerifyingKey>,
    pub threshold: usize,
}

/// The records a leader proposes for batch `seq`: held, due, not yet consumed, by proposal id.
pub fn next_config(
    engine: &Engine,
    held: &BTreeMap<u64, SignedBookConfig>,
    seq: u64,
) -> Vec<SignedBookConfig> {
    held.values()
        .filter(|c| c.activate_at_batch <= seq && !engine.config_consumed(c.proposal_id))
        .take(MAX_CONFIG_PER_BATCH)
        .cloned()
        .collect()
}

/// Follower check of a body's records for batch `seq` (see the module docs).
pub fn config_valid(
    engine: &Engine,
    ops: Option<&OpsKeys>,
    held: &BTreeMap<u64, SignedBookConfig>,
    records: &[SignedBookConfig],
    seq: u64,
) -> bool {
    if records.len() > MAX_CONFIG_PER_BATCH {
        return false;
    }
    if !records.is_empty() {
        let Some(ops) = ops else {
            return false;
        };
        let ordered = records
            .windows(2)
            .all(|w| w[0].proposal_id < w[1].proposal_id);
        let each = records.iter().all(|c| {
            c.activate_at_batch <= seq && !engine.config_consumed(c.proposal_id) && c.verify(ops)
        });
        if !ordered || !each {
            return false;
        }
    }
    // Censorship guard: an overdue held record must be in a body that has room for it.
    records.len() == MAX_CONFIG_PER_BATCH
        || held.values().all(|c| {
            engine.config_consumed(c.proposal_id)
                || c.activate_at_batch.saturating_add(CONFIG_GRACE_BATCHES) > seq
                || records.iter().any(|r| r.proposal_id == c.proposal_id)
        })
}
