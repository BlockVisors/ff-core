//! Quarantine dwell outcomes and copy-on-write shadow execution (Arch §6.1 item 6).
//!
//! A quarantined request can be executed against a snapshot copy of the state machine to label
//! what it would have done. The live engine is never touched; the shadow copy is discarded.
//! Each (snapshot, decision, outcome) triple goes to the calibration store, which is append-only
//! and hash-chained.

use ff_book::{Engine, Outcome, Verdict};
use ff_wire::Request;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DwellAction {
    Drop,
    DelayAndReinspect,
    Shadow,
}

#[derive(Clone, Debug)]
pub struct ShadowResult {
    pub outcome: Outcome,
    pub filled_qty: u64,
}

/// Executes `reqs` on a copy of `live`. `live` is borrowed immutably: the type system guarantees
/// shadow execution cannot mutate live state.
pub fn shadow_execute(live: &Engine, reqs: &[Request]) -> Vec<ShadowResult> {
    let mut copy = live.clone();
    reqs.iter()
        .map(|r| {
            let outcome = copy.apply(r, Verdict::Valid);
            let filled_qty = outcome.fills.iter().map(|f| f.qty).sum();
            ShadowResult {
                outcome,
                filled_qty,
            }
        })
        .collect()
}

/// Append-only, hash-chained calibration store.
#[derive(Default)]
pub struct CalibrationStore {
    pub head: [u8; 32],
    pub entries: Vec<(u64, u32, u16, bool)>,
}

impl CalibrationStore {
    pub fn append(
        &mut self,
        snapshot_time_ns: u64,
        model_version: u32,
        calibrated_q16: u16,
        outcome: bool,
    ) {
        self.head = Sha256::new()
            .chain_update(self.head)
            .chain_update(snapshot_time_ns.to_be_bytes())
            .chain_update(model_version.to_be_bytes())
            .chain_update(calibrated_q16.to_be_bytes())
            .chain_update([outcome as u8])
            .finalize()
            .into();
        self.entries
            .push((snapshot_time_ns, model_version, calibrated_q16, outcome));
    }
}
