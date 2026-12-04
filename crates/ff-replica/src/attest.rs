//! Window attestation (S3): the replica's side of the window certificate.
//!
//! A proof window's public inputs are proposed by the window builder (the settlement follower in
//! the soak). Each replica signs EIP-191(pi_hash) with its settlement key, but only after checking
//! the proposal against its own committed state:
//!
//! * `chain_id` and `verifier` are the ones this replica settles to;
//! * `batch_chain_commitment` equals the chain value after `last_batch_seq` in its own log;
//! * `sigma_prev` and `sigma_next` equal its own state roots after `first_batch_seq - 1` and
//!   `last_batch_seq`;
//! * the exit root, per-asset totals, deposit and withdrawal chain heads and forced-inclusion
//!   coverage equal what its own settlement view computes from its engine after `last_batch_seq`;
//! * it has not signed different public inputs for the same window id (no equivocation), and a
//!   window it signs starts right after the last window it signed when the ids are consecutive.
//!
//! The replica records its settlement state after every committed batch, for a bounded number of
//! batches, so a check never needs the engine to rewind. A replica that skipped batches by
//! installing a checkpoint has no record for them and abstains from windows that need one.

use crate::Replica;
use ff_book::Engine;
use ff_settle::eth::Address;
use ff_settle::pi::{sign_window, PublicInputs};
use k256::ecdsa::SigningKey;
use std::collections::BTreeMap;

/// Settlement values a replica derives from its own engine after a committed batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementView {
    pub exit_root: [u8; 32],
    pub domain_totals: Vec<u128>,
    pub deposit_chain_head: [u8; 32],
    pub withdrawal_chain_head: [u8; 32],
    pub forced_covered: [u8; 32],
    pub forced_processed: u64,
}

/// How a replica derives its [`SettlementView`] (account and token addressing live outside the
/// replica). It runs in two parts so the per-batch cost stays small: `capture` copies what the
/// view needs out of the engine after every committed batch (balances, totals), and `derive`
/// builds the view (the exit tree) from a capture only when a window is checked.
pub struct ViewFn {
    pub capture: CaptureFn,
    pub derive: DeriveFn,
}
pub type CaptureFn = Box<dyn Fn(&Engine) -> Vec<u128> + Send + Sync>;
pub type DeriveFn = Box<dyn Fn(&[u128]) -> SettlementView + Send + Sync>;

#[derive(Clone, Debug)]
struct Recorded {
    sigma: [u8; 32],
    chain: [u8; 32],
    capture: Vec<u128>,
}

/// Why a replica does not sign a proposed window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The replica has not committed `last_batch_seq` yet. Ask again later.
    NotYet,
    /// The replica has no record for a batch the check needs (pruned, or skipped by a checkpoint
    /// install). It abstains.
    Unavailable,
    WrongChain,
    BadRange,
    /// A public input differs from the replica's own state. Names the first field that differs.
    Mismatch(&'static str),
    /// The replica already signed different public inputs for this window id.
    Equivocation,
    /// Consecutive window ids whose batch ranges do not join up.
    Discontinuous,
}

pub struct Attestor {
    key: SigningKey,
    chain_id: u64,
    verifier: Address,
    view: ViewFn,
    keep: usize,
    records: BTreeMap<u64, Recorded>,
    /// window_id → (pi_hash, first_batch_seq, last_batch_seq) of windows signed, bounded.
    signed: BTreeMap<u64, ([u8; 32], u64, u64)>,
    pub signatures: u64,
    pub refusals: u64,
}

const SIGNED_KEPT: usize = 1_024;

impl Attestor {
    /// `keep`: committed batches whose settlement state stays on record. It must cover the
    /// longest window plus the lag between a replica's commit and the proposal.
    pub fn new(
        key: SigningKey,
        chain_id: u64,
        verifier: Address,
        view: ViewFn,
        keep: usize,
    ) -> Self {
        Self {
            key,
            chain_id,
            verifier,
            view,
            keep: keep.max(2),
            records: BTreeMap::new(),
            signed: BTreeMap::new(),
            signatures: 0,
            refusals: 0,
        }
    }

    pub(crate) fn record(&mut self, seq: u64, sigma: [u8; 32], chain: [u8; 32], engine: &Engine) {
        let capture = (self.view.capture)(engine);
        self.records.insert(
            seq,
            Recorded {
                sigma,
                chain,
                capture,
            },
        );
        while self.records.len() > self.keep {
            self.records.pop_first();
        }
    }

    pub fn records(&self) -> usize {
        self.records.len()
    }

    fn check(&self, pi: &PublicInputs, committed: u64) -> Result<[u8; 32], Refusal> {
        if pi.chain_id != self.chain_id || pi.verifier != self.verifier {
            return Err(Refusal::WrongChain);
        }
        if pi.first_batch_seq == 0 || pi.first_batch_seq > pi.last_batch_seq {
            return Err(Refusal::BadRange);
        }
        if pi.last_batch_seq > committed {
            return Err(Refusal::NotYet);
        }
        let h = pi.hash();
        if let Some(&(prev, _, _)) = self.signed.get(&pi.window_id) {
            return if prev == h {
                Ok(h)
            } else {
                Err(Refusal::Equivocation)
            };
        }
        if let Some(&(_, _, last)) = pi
            .window_id
            .checked_sub(1)
            .and_then(|id| self.signed.get(&id))
        {
            if pi.first_batch_seq != last + 1 {
                return Err(Refusal::Discontinuous);
            }
        }
        if let Some(&(_, first, _)) = self.signed.get(&(pi.window_id + 1)) {
            if pi.last_batch_seq + 1 != first {
                return Err(Refusal::Discontinuous);
            }
        }
        let (Some(before), Some(end)) = (
            self.records.get(&(pi.first_batch_seq - 1)),
            self.records.get(&pi.last_batch_seq),
        ) else {
            return Err(Refusal::Unavailable);
        };
        if pi.sigma_prev != before.sigma {
            return Err(Refusal::Mismatch("sigma_prev"));
        }
        if pi.sigma_next != end.sigma {
            return Err(Refusal::Mismatch("sigma_next"));
        }
        if pi.batch_chain_commitment != end.chain {
            return Err(Refusal::Mismatch("batch_chain_commitment"));
        }
        let v = (self.view.derive)(&end.capture);
        let checks: [(&'static str, bool); 6] = [
            ("exit_root", pi.exit_root == v.exit_root),
            ("domain_totals", pi.domain_totals == v.domain_totals),
            (
                "deposit_chain_head",
                pi.deposit_chain_head == v.deposit_chain_head,
            ),
            (
                "withdrawal_chain_head",
                pi.withdrawal_chain_head == v.withdrawal_chain_head,
            ),
            ("forced_covered", pi.forced_covered == v.forced_covered),
            (
                "forced_processed",
                pi.forced_processed == v.forced_processed,
            ),
        ];
        match checks.iter().find(|(_, ok)| !ok) {
            Some((field, _)) => Err(Refusal::Mismatch(field)),
            None => Ok(h),
        }
    }
}

impl Replica {
    /// Gives the replica a settlement key and view so it can attest windows. Records start with
    /// the current committed state (the genesis state for a new replica).
    pub fn set_attestor(&mut self, mut a: Attestor) {
        a.record(
            self.committed_seq(),
            self.engine.state_root(),
            self.chain,
            &self.engine,
        );
        self.attestor = Some(a);
    }

    pub fn attestor(&self) -> Option<&Attestor> {
        self.attestor.as_ref()
    }

    /// Checks a proposed window against this replica's own committed state and, if every public
    /// input matches, signs it (65 bytes, v ∈ {27, 28}). Signing the same inputs again returns
    /// the same signature.
    pub fn attest_window(&mut self, pi: &PublicInputs) -> Result<[u8; 65], Refusal> {
        let committed = self.committed_seq();
        let a = self.attestor.as_mut().ok_or(Refusal::Unavailable)?;
        match a.check(pi, committed) {
            Ok(h) => {
                a.signed
                    .insert(pi.window_id, (h, pi.first_batch_seq, pi.last_batch_seq));
                while a.signed.len() > SIGNED_KEPT {
                    a.signed.pop_first();
                }
                a.signatures += 1;
                Ok(sign_window(&a.key, pi))
            }
            Err(e) => {
                if e != Refusal::NotYet {
                    a.refusals += 1;
                }
                Err(e)
            }
        }
    }
}
