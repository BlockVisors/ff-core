//! Client-facing finality receipts (Arch §7.5). The publisher builds them only from committed
//! batches, so SPECULATIVE results are never visible to clients (invariant I6).

use ff_book::{FillInfo, Outcome, RejectReason, Status};
use ff_wire::SignedRequest;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finality {
    LocallyFinal,
    GloballyFinal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Global {
    pub l1_chain_id: u64,
    pub l1_tx_hash: [u8; 32],
    pub proof_window_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityReceipt {
    pub receipt_id: [u8; 32],
    pub client_ref: u64,
    pub account: u32,
    pub market_id: u32,
    pub kind: ff_wire::Kind,
    pub status: Status,
    pub reject_reason: Option<RejectReason>,
    pub fills: Vec<FillInfo>,
    pub finality: Finality,
    pub batch_seq: u64,
    pub qc_hash: [u8; 32],
    pub local_commit_time_ns: u64,
    pub global: Option<Global>,
    /// The request's signed expiry (request format v2): the gateway keeps this receipt for
    /// duplicate answers until then.
    pub expires_at_ns: u64,
}

pub fn build(
    req: &SignedRequest,
    o: &Outcome,
    batch_seq: u64,
    qc_hash: [u8; 32],
    commit_time_ns: u64,
) -> FinalityReceipt {
    FinalityReceipt {
        receipt_id: req.req.digest(),
        client_ref: req.req.client_ref,
        account: req.req.trader_handle,
        market_id: req.req.market_id,
        kind: req.req.kind,
        status: o.status,
        reject_reason: match o.status {
            Status::Rejected(r) => Some(r),
            _ => None,
        },
        fills: o.fills.clone(),
        finality: Finality::LocallyFinal,
        batch_seq,
        qc_hash,
        local_commit_time_ns: commit_time_ns,
        global: None,
        expires_at_ns: req.req.expires_at_ns,
    }
}

impl FinalityReceipt {
    /// GLOBALLY_FINAL upgrade when the settlement verifier accepts a proof covering the batch.
    pub fn upgrade(&mut self, g: Global) {
        self.finality = Finality::GloballyFinal;
        self.global = Some(g);
    }
}
