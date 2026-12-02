//! Sequenced records the strategy runtime consumes (Arch §6.5 record table).
//!
//! * `JudgmentRecord` (C14): the leader embeds a signed provider response; followers check the
//!   adapter signature, the model_version allow-list and freshness against batch time. The
//!   recorded value is replayed, never re-queried. Modules read it through `read_judgment`.
//! * `ConfigRecord`: governance-signed configuration applied at a batch boundary (module upgrade,
//!   parameter values exposed through `read_param`).
//!
//! `ParamUpdate` (Family 3) is not consumed here: Family 3 stays in shadow mode, and nothing in
//! the platform reads its output until privacy counsel signs off.

use crate::cache::Hash32;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudgmentRecord {
    pub provider_id: u32,
    pub model_version: u32,
    pub question_id: u32,
    pub capture_time_ns: u64,
    pub expires_at_ns: u64,
    pub value_q16: i32,
    pub conf_q16: u32,
    /// Adapter signature over [`JudgmentRecord::signing_bytes`].
    pub signature: [u8; 64],
}

impl JudgmentRecord {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = b"ff-judgment-record/v1".to_vec();
        b.extend_from_slice(&self.provider_id.to_be_bytes());
        b.extend_from_slice(&self.model_version.to_be_bytes());
        b.extend_from_slice(&self.question_id.to_be_bytes());
        b.extend_from_slice(&self.capture_time_ns.to_be_bytes());
        b.extend_from_slice(&self.expires_at_ns.to_be_bytes());
        b.extend_from_slice(&self.value_q16.to_be_bytes());
        b.extend_from_slice(&self.conf_q16.to_be_bytes());
        b
    }

    /// Adapter side: sign a response for sequencing.
    pub fn signed(mut self, key: &SigningKey) -> Self {
        self.signature = key.sign(&self.signing_bytes()).to_bytes();
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum JudgmentReject {
    UnknownProvider,
    BadSignature,
    ModelNotAllowed,
    CapturedAfterBatch,
    Stale,
    Expired,
}

/// Follower-side policy for judgment records (public configuration, set by `ConfigRecord`).
#[derive(Clone, Debug, Default)]
pub struct JudgmentPolicy {
    pub providers: BTreeMap<u32, VerifyingKey>,
    /// (provider_id, model_version) pairs allowed.
    pub allowed_models: Vec<(u32, u32)>,
    /// Max capture age relative to batch time.
    pub max_capture_age_ns: u64,
}

impl JudgmentPolicy {
    pub fn verify(&self, r: &JudgmentRecord, batch_time_ns: u64) -> Result<(), JudgmentReject> {
        let k = self
            .providers
            .get(&r.provider_id)
            .ok_or(JudgmentReject::UnknownProvider)?;
        k.verify(&r.signing_bytes(), &Signature::from_bytes(&r.signature))
            .map_err(|_| JudgmentReject::BadSignature)?;
        if !self
            .allowed_models
            .contains(&(r.provider_id, r.model_version))
        {
            return Err(JudgmentReject::ModelNotAllowed);
        }
        if r.capture_time_ns > batch_time_ns {
            return Err(JudgmentReject::CapturedAfterBatch);
        }
        if batch_time_ns - r.capture_time_ns > self.max_capture_age_ns {
            return Err(JudgmentReject::Stale);
        }
        if r.expires_at_ns <= batch_time_ns {
            return Err(JudgmentReject::Expired);
        }
        Ok(())
    }
}

/// Latest sequenced value per question. Reads at a batch time return `None` once expired.
#[derive(Clone, Debug, Default)]
pub struct JudgmentLog {
    latest: BTreeMap<u32, JudgmentRecord>,
}

impl JudgmentLog {
    pub fn record(&mut self, r: JudgmentRecord) {
        let replace = self
            .latest
            .get(&r.question_id)
            .map(|old| r.capture_time_ns >= old.capture_time_ns)
            .unwrap_or(true);
        if replace {
            self.latest.insert(r.question_id, r);
        }
    }

    pub fn read(&self, question_id: u32, batch_time_ns: u64) -> Option<i32> {
        self.latest
            .get(&question_id)
            .filter(|r| r.expires_at_ns > batch_time_ns)
            .map(|r| r.value_q16)
    }

    pub fn questions(&self) -> impl Iterator<Item = u32> + '_ {
        self.latest.keys().copied()
    }
}

/// Governance configuration applied at a batch boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigRecord {
    /// Load `module_hash` as standby for `market` now; switch at the start of `activate_at_batch`.
    /// Every replica switches at the same sequence number.
    ModuleUpgrade {
        market: u32,
        module_hash: Hash32,
        activate_at_batch: u64,
        /// Account the module trades from (a vault account).
        account: u32,
    },
    /// Remove the module for `market` at the start of `at_batch`.
    ModuleRemove { market: u32, at_batch: u64 },
    /// Public, anchored parameter value modules read through `read_param`.
    SetParam { id: u32, value: i64 },
}
