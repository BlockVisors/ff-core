//! Credential cache (Arch §6.6). Filled ONLY by sequenced `CredentialUpdate` records, so every
//! replica holds the same cache at the same sequence number and admission is deterministic.
//! The registry watcher proposes updates off the hot path from a finalized L1 height; followers
//! check each update against their own view of the registry at that height before voting.
//!
//! Fail closed: if the newest update is older than `max_age_s` at batch time, every lookup is
//! denied until a fresh update is sequenced.

use std::collections::BTreeMap;

pub type Hash32 = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub fuel_p99: u64,
    pub peak_pages: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedCredential {
    pub module_hash: Hash32,
    pub cost_model_id: Hash32,
    pub host_interface_id: Hash32,
    pub envelope: Envelope,
    /// Unix seconds.
    pub expiry_s: u64,
    pub payload_digest: Hash32,
    pub revoked: bool,
}

/// Sequenced record: the registry state for a set of modules at a finalized L1 height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialUpdate {
    pub l1_height: u64,
    pub l1_timestamp_s: u64,
    pub credentials: Vec<CachedCredential>,
}

/// A follower's own view of the registry at a finalized height (an L1 client in production).
pub trait FinalizedRegistry {
    fn credential_at(&self, height: u64, module_hash: &Hash32) -> Option<CachedCredential>;
    fn timestamp_at(&self, height: u64) -> Option<u64>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateReject {
    HeightNotMonotonic {
        have: u64,
        got: u64,
    },
    TimestampMismatch,
    /// The proposed credential differs from what this follower reads at that height.
    Mismatch(Hash32),
}

/// Follower check before voting on a batch that carries a `CredentialUpdate`.
pub fn verify_update(
    u: &CredentialUpdate,
    cache: &CredentialCache,
    view: &dyn FinalizedRegistry,
) -> Result<(), UpdateReject> {
    if u.l1_height <= cache.l1_height && cache.l1_height != 0 {
        return Err(UpdateReject::HeightNotMonotonic {
            have: cache.l1_height,
            got: u.l1_height,
        });
    }
    if view.timestamp_at(u.l1_height) != Some(u.l1_timestamp_s) {
        return Err(UpdateReject::TimestampMismatch);
    }
    for c in &u.credentials {
        if view.credential_at(u.l1_height, &c.module_hash).as_ref() != Some(c) {
            return Err(UpdateReject::Mismatch(c.module_hash));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Deny {
    /// No update newer than `max_age_s` (or none at all): everything is denied.
    CacheStale {
        age_s: u64,
    },
    NotFound,
    Expired,
    Revoked,
    CostModelMismatch,
    HostInterfaceMismatch,
    /// The module was suspended under this credential; a new credential is required.
    SuspendedUnderCredential,
    ModuleBytesMismatch,
    Runtime(String),
}

#[derive(Clone, Debug, Default)]
pub struct CredentialCache {
    entries: BTreeMap<Hash32, CachedCredential>,
    l1_height: u64,
    l1_timestamp_s: u64,
    pub max_age_s: u64,
}

impl CredentialCache {
    pub fn new(max_age_s: u64) -> Self {
        Self {
            max_age_s,
            ..Default::default()
        }
    }

    /// Applies a sequenced, already-verified update.
    pub fn apply(&mut self, u: &CredentialUpdate) {
        self.l1_height = u.l1_height;
        self.l1_timestamp_s = u.l1_timestamp_s;
        for c in &u.credentials {
            self.entries.insert(c.module_hash, c.clone());
        }
    }

    pub fn l1_height(&self) -> u64 {
        self.l1_height
    }

    /// Fail-closed lookup at batch time (unix seconds).
    pub fn lookup(
        &self,
        module_hash: &Hash32,
        cost_model_id: &Hash32,
        host_interface_id: &Hash32,
        batch_time_s: u64,
    ) -> Result<&CachedCredential, Deny> {
        let age_s = batch_time_s.saturating_sub(self.l1_timestamp_s);
        if self.l1_height == 0 || age_s > self.max_age_s {
            return Err(Deny::CacheStale { age_s });
        }
        let c = self.entries.get(module_hash).ok_or(Deny::NotFound)?;
        if c.revoked {
            return Err(Deny::Revoked);
        }
        if c.expiry_s <= batch_time_s {
            return Err(Deny::Expired);
        }
        if &c.cost_model_id != cost_model_id {
            return Err(Deny::CostModelMismatch);
        }
        if &c.host_interface_id != host_interface_id {
            return Err(Deny::HostInterfaceMismatch);
        }
        Ok(c)
    }
}
