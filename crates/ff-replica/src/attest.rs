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
//! * the exit root, per-asset totals and deposit and withdrawal chain heads equal what its own
//!   settlement view computes from its engine after `last_batch_seq`;
//! * the forced-inclusion coverage hash and count equal the forced entries its own committed
//!   batches in the window covered, with their verdicts, in order;
//! * it has not signed different public inputs for the same window id (no equivocation), and a
//!   window it signs starts right after the last window it signed when the ids are consecutive.
//!
//! The replica records its settlement state after every committed batch, for a bounded number of
//! batches, so a check never needs the engine to rewind. The state comes from a
//! [`SettlementTracker`], which keeps the exit tree incrementally: per batch it updates only the
//! accounts the batch touched, so a record is a root and the totals, whatever the number of
//! accounts. A replica that skipped batches by installing a checkpoint has no record for them and
//! abstains from windows that need one; its tracker rebuilds from the installed state.

use crate::msg::BatchBody;
use crate::Replica;
use ff_book::{Engine, Outcome};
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
}

/// Keeps a replica's [`SettlementView`] up to date as batches commit. Account and token
/// addressing live outside the replica, in the tracker the operator supplies.
pub trait SettlementTracker: Send + Sync {
    /// Rebuilds from scratch: at start-up and after a checkpoint install.
    fn reset(&mut self, engine: &Engine) -> SettlementView;
    /// After a committed batch: `engine` is the state after it. An implementation may update
    /// only the accounts the batch touched.
    fn on_commit(
        &mut self,
        engine: &Engine,
        body: &BatchBody,
        outcomes: &[Outcome],
    ) -> SettlementView;
}

#[derive(Clone, Debug)]
struct Recorded {
    sigma: [u8; 32],
    chain: [u8; 32],
    view: SettlementView,
    /// Forced entries the batch covered, with their verdicts (empty for a reset record).
    forced: Vec<([u8; 32], u8)>,
    /// The book's forced cursor after the batch.
    forced_total: u64,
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
    tracker: Box<dyn SettlementTracker>,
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
        tracker: Box<dyn SettlementTracker>,
        keep: usize,
    ) -> Self {
        Self {
            key,
            chain_id,
            verifier,
            tracker,
            keep: keep.max(2),
            records: BTreeMap::new(),
            signed: BTreeMap::new(),
            signatures: 0,
            refusals: 0,
        }
    }

    /// Records the state after batch `seq`. `batch` is the committed batch, or `None` when the
    /// engine was replaced wholesale (start-up, checkpoint install).
    pub(crate) fn record(
        &mut self,
        seq: u64,
        sigma: [u8; 32],
        chain: [u8; 32],
        engine: &Engine,
        batch: Option<(&BatchBody, &[Outcome])>,
    ) {
        let (view, forced) = match batch {
            Some((body, outcomes)) => (
                self.tracker.on_commit(engine, body, outcomes),
                body.forced
                    .iter()
                    .map(|f| (f.entry.digest, f.verdict))
                    .collect(),
            ),
            None => (self.tracker.reset(engine), Vec::new()),
        };
        self.records.insert(
            seq,
            Recorded {
                sigma,
                chain,
                view,
                forced,
                forced_total: engine.bridge().forced_processed,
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
        // Forced coverage restarts from zero each window: fold the window's batches in order.
        let mut covered = [0u8; 32];
        for seq in pi.first_batch_seq..=pi.last_batch_seq {
            let Some(r) = self.records.get(&seq) else {
                return Err(Refusal::Unavailable);
            };
            for (d, v) in &r.forced {
                covered = ff_settle::chains::forced_next(&covered, d, *v);
            }
        }
        let processed = end.forced_total - before.forced_total;
        let v = &end.view;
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
            ("forced_covered", pi.forced_covered == covered),
            ("forced_processed", pi.forced_processed == processed),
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
            None,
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

/// A [`SettlementTracker`] over a fixed set of accounts and assets: one exit leaf per (account,
/// asset), in that asset's bridge domain (one token per domain, as `Bridge.sol` keeps it). Per
/// committed batch it updates only the leaves of the accounts the
/// batch touched (each deposit's account, each forced or ordinary request's trader, each fill's
/// maker, and the fee account when there were fills), hashing each affected node of the exit
/// tree once per batch. The deposit and withdrawal chain heads come from the book's bridge
/// registers. The attestor, not the tracker, derives forced-inclusion coverage from the batch
/// bodies.
pub struct ExitTreeTracker {
    /// (engine account handle, settlement address).
    accounts: Vec<(u32, Address)>,
    /// (engine asset id, token address, bridge domain), in the verifier's domain order.
    assets: Vec<(u8, Address, u32)>,
    tree: ff_settle::exit_tree::ExitTree,
    /// handle → per-asset leaf index in `tree`.
    index: BTreeMap<u32, Vec<usize>>,
}

impl ExitTreeTracker {
    pub fn new(accounts: Vec<(u32, Address)>, assets: Vec<(u8, Address, u32)>) -> Self {
        Self {
            accounts,
            assets,
            tree: ff_settle::exit_tree::ExitTree::build(Vec::new()),
            index: BTreeMap::new(),
        }
    }

    fn view(&self, engine: &Engine) -> SettlementView {
        let bridge = engine.bridge();
        SettlementView {
            exit_root: self.tree.root(),
            domain_totals: self
                .assets
                .iter()
                .map(|&(a, _, _)| engine.total(a))
                .collect(),
            deposit_chain_head: bridge.deposit_head,
            withdrawal_chain_head: bridge.withdrawal_head,
        }
    }

    fn changes_for(&self, engine: &Engine, handle: u32, out: &mut Vec<(usize, u128, u128)>) {
        let Some(idx) = self.index.get(&handle) else {
            return;
        };
        for (&i, &(asset, _, _)) in idx.iter().zip(&self.assets) {
            let (avail, locked) = engine.balance(handle, asset);
            out.push((i, avail as u128, locked as u128));
        }
    }
}

impl SettlementTracker for ExitTreeTracker {
    fn reset(&mut self, engine: &Engine) -> SettlementView {
        use ff_settle::exit_tree::{ExitEntry, ExitTree};
        let mut entries = Vec::with_capacity(self.accounts.len() * self.assets.len());
        for &(h, account) in &self.accounts {
            for &(asset, token, domain) in &self.assets {
                let (avail, locked) = engine.balance(h, asset);
                entries.push(ExitEntry {
                    account,
                    token,
                    domain,
                    available: avail as u128,
                    locked: locked as u128,
                });
            }
        }
        self.tree = ExitTree::build(entries);
        self.index = self
            .accounts
            .iter()
            .map(|&(h, account)| {
                let idx = self
                    .assets
                    .iter()
                    .map(|&(_, token, domain)| {
                        let key = (account, token, domain);
                        self.tree
                            .entries
                            .binary_search_by(|e| (e.account, e.token, e.domain).cmp(&key))
                            .expect("entry just built")
                    })
                    .collect();
                (h, idx)
            })
            .collect();
        self.view(engine)
    }

    fn on_commit(
        &mut self,
        engine: &Engine,
        body: &BatchBody,
        outcomes: &[Outcome],
    ) -> SettlementView {
        let mut touched: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        for d in &body.deposits {
            touched.extend(engine.account_of_address(&d.account));
        }
        for f in &body.forced {
            touched.extend(f.request.map(|r| r.req.trader_handle));
        }
        for r in &body.requests {
            touched.insert(r.req.trader_handle);
        }
        for o in outcomes {
            touched.extend(o.fills.iter().map(|f| f.maker_account));
        }
        if outcomes.iter().any(|o| !o.fills.is_empty()) {
            // Fills pay fees into the fee account.
            touched.insert(engine.fee_account());
        }
        let mut changes = Vec::with_capacity(touched.len() * self.assets.len());
        for h in touched {
            self.changes_for(engine, h, &mut changes);
        }
        self.tree.set_balances(&changes);
        self.view(engine)
    }
}
