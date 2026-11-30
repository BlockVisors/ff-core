//! The single verdict writer and the per-cycle pipeline (Arch §6.1 warm path).
//!
//! Fallback rule: if the primary provider errors or misses its deadline D, the deterministic
//! baseline runs in the same cycle, so a provider outage costs at most one Δ.

use crate::calib::Calibration;
use crate::hysteresis::{HystParams, HysteresisEngine};
use crate::swap::ConfigCell;
use ff_ingress::{Hysteresis, VerdictTable, VerdictWrite};
use ff_judgment_api::*;
use std::sync::Arc;

/// One active model: provider plus everything keyed by its model_version.
pub struct ActiveModel {
    pub provider: Arc<dyn JudgmentProvider>,
    pub calibration: Calibration,
    /// [TS] qualifying threshold on the calibrated score for this model_version.
    pub qualify_q16: u16,
    pub hyst: HystParams,
}

#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub delta_ns: u64,
    pub m_missed_cycles: u64,
    pub ttl_ns: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    TtlTooShort { min_ns: u64 },
    BadHysteresis,
    BadCalibration,
}

/// TTL ≥ (m+1)·Δ + D (Arch §6.1).
pub fn check_ttl(t: &Timing, d_ns: u64) -> Result<(), ConfigError> {
    let min = (t.m_missed_cycles + 1) * t.delta_ns + d_ns;
    if t.ttl_ns < min {
        Err(ConfigError::TtlTooShort { min_ns: min })
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CycleStats {
    pub used_fallback: bool,
    pub written: u32,
    pub expired_on_arrival: u32,
    pub table_full: u32,
}

pub struct Writer {
    pub table: Arc<VerdictTable>,
    pub model: Arc<ConfigCell<ActiveModel>>,
    pub baseline: ActiveModel,
    pub timing: Timing,
    hyst: HysteresisEngine,
    sig: [u16; 256],
}

impl Writer {
    pub fn new(
        table: Arc<VerdictTable>,
        model: Arc<ConfigCell<ActiveModel>>,
        baseline: ActiveModel,
        timing: Timing,
    ) -> Result<Self, ConfigError> {
        for m in [&*model.load(), &baseline] {
            check_ttl(&timing, m.provider.deadline().as_nanos() as u64)?;
            if !m.hyst.valid() {
                return Err(ConfigError::BadHysteresis);
            }
            if !m.calibration.validate() {
                return Err(ConfigError::BadCalibration);
            }
        }
        Ok(Self {
            table,
            model,
            baseline,
            timing,
            hyst: HysteresisEngine::default(),
            sig: crate::encoder::sigmoid_table(),
        })
    }

    /// Runs one cycle. `elapsed_ns(provider)` is how long the call took (measured by the caller,
    /// or simulated in tests); a result later than D is discarded.
    pub fn cycle(
        &mut self,
        frame: &SnapshotFrame,
        now_ns: u64,
        elapsed_ns: impl Fn(&dyn JudgmentProvider) -> u64,
    ) -> CycleStats {
        let mut st = CycleStats::default();
        let active = self.model.load_full();
        let primary = active.provider.evaluate(frame).ok().filter(|_| {
            elapsed_ns(&*active.provider) <= active.provider.deadline().as_nanos() as u64
        });
        let (raw, m) = match primary {
            Some(r) => (r, &*active),
            None => {
                st.used_fallback = true;
                match self.baseline.provider.evaluate(frame) {
                    Ok(r) => (r, &self.baseline),
                    Err(_) => return st,
                }
            }
        };
        for v in &raw.verdicts {
            let p = m.calibration.apply(v.score_q16, &self.sig);
            let h = self.hyst.update(v.key, p >= m.qualify_q16, m.hyst);
            let w = VerdictWrite {
                model_version: raw.model_version.0,
                key: v.key,
                snapshot_time_ns: raw.snapshot_time_ns,
                ttl_ns: self.timing.ttl_ns,
                score_q16: p,
                conf_q16: v.label_conf_q16,
                overlay: raw.provider.0 as u16,
                label: v.label,
                key_class: 0,
                hysteresis: h,
            };
            match self.table.write(&w, now_ns) {
                Ok(()) => st.written += 1,
                Err(ff_ingress::verdict::WriteError::ExpiredOnArrival) => {
                    st.expired_on_arrival += 1
                }
                Err(ff_ingress::verdict::WriteError::TableFull) => st.table_full += 1,
            }
        }
        st
    }

    pub fn state(&self, key: u64) -> Hysteresis {
        self.hyst.state(key)
    }
}
