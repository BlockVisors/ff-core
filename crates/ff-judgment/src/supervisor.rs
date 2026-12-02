//! Supervisory breaker (Arch §6.1 warm path, Family 1 error-bounding).
//!
//! * Quarantine fraction over a rolling window W_b (bucketed, integer counts). Above F_max the
//!   breaker opens and classifier-driven quarantine is suspended (`admit()` reads the word).
//!   It re-arms only after a full window below F_re < F_max and with calibration back in bounds.
//! * Calibration drift: rolling ECE on labelled outcomes above `ece_max_ppm` also opens it.
//! * Clock regression (a snapshot older than the last one seen) sets `clock_invalid`, which makes
//!   every verdict read as expired; it clears after `resync_frames` monotonic frames.
//! F_max, F_re and the drift limit are `[TS]` as tuned.

use crate::calib::ece;
use ff_ingress::Supervisor;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;

#[derive(Clone, Copy, Debug)]
pub struct SupParams {
    pub window_ns: u64,
    pub buckets: usize,
    pub f_max_q16: u32,
    pub f_re_q16: u32,
    pub ece_max_ppm: u32,
    pub ece_window: usize,
    pub ece_bins: u32,
    pub resync_frames: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TripReason {
    QuarantineFraction,
    CalibrationDrift,
}

pub struct SupervisorTask {
    p: SupParams,
    buckets: VecDeque<(u64, u64, u64)>, // (bucket index, quarantined, total)
    outcomes: VecDeque<(u16, bool)>,
    last_snapshot_ns: u64,
    good_frames: u32,
    below_since_bucket: Option<u64>,
    pub trips: Vec<(u64, TripReason)>,
}

impl SupervisorTask {
    pub fn new(p: SupParams) -> Self {
        assert!(p.f_re_q16 < p.f_max_q16 && p.buckets > 0);
        Self {
            p,
            buckets: VecDeque::new(),
            outcomes: VecDeque::new(),
            last_snapshot_ns: 0,
            good_frames: 0,
            below_since_bucket: None,
            trips: Vec::new(),
        }
    }

    fn bucket(&self, t: u64) -> u64 {
        t / (self.p.window_ns / self.p.buckets as u64).max(1)
    }

    /// Called by ingress telemetry (shared-memory counters in production).
    pub fn record_dispositions(&mut self, now_ns: u64, quarantined: u64, total: u64) {
        let b = self.bucket(now_ns);
        match self.buckets.back_mut() {
            Some(x) if x.0 == b => {
                x.1 += quarantined;
                x.2 += total;
            }
            _ => self.buckets.push_back((b, quarantined, total)),
        }
        while self
            .buckets
            .front()
            .is_some_and(|x| x.0 + (self.p.buckets as u64) <= b)
        {
            self.buckets.pop_front();
        }
    }

    pub fn record_outcome(&mut self, calibrated_q16: u16, outcome: bool) {
        self.outcomes.push_back((calibrated_q16, outcome));
        while self.outcomes.len() > self.p.ece_window {
            self.outcomes.pop_front();
        }
    }

    pub fn fraction_q16(&self) -> u32 {
        let (q, t) = self
            .buckets
            .iter()
            .fold((0u64, 0u64), |a, x| (a.0 + x.1, a.1 + x.2));
        if t == 0 {
            0
        } else {
            ((q << 16) / t) as u32
        }
    }

    pub fn drift_ppm(&self) -> Option<u32> {
        (self.outcomes.len() >= self.p.ece_window).then(|| {
            ece(
                &self.outcomes.iter().copied().collect::<Vec<_>>(),
                self.p.ece_bins,
            )
        })
    }

    /// Observes a frame's capture time (monotonic clock); handles regression.
    pub fn observe_snapshot(&mut self, t_s: u64, sup: &Supervisor) {
        if t_s < self.last_snapshot_ns {
            sup.clock_invalid.store(true, Ordering::Release);
            self.good_frames = 0;
        } else if sup.clock_invalid.load(Ordering::Acquire) {
            self.good_frames += 1;
            if self.good_frames >= self.p.resync_frames {
                sup.clock_invalid.store(false, Ordering::Release);
            }
        }
        self.last_snapshot_ns = self.last_snapshot_ns.max(t_s);
    }

    /// One supervisor evaluation; flips `breaker_open` (one shared word).
    pub fn evaluate(&mut self, now_ns: u64, sup: &Supervisor) {
        let f = self.fraction_q16();
        let drift = self.drift_ppm();
        let drift_bad = drift.is_some_and(|d| d > self.p.ece_max_ppm);
        let open = sup.breaker_open.load(Ordering::Acquire);
        if !open {
            let reason = if f > self.p.f_max_q16 {
                Some(TripReason::QuarantineFraction)
            } else if drift_bad {
                Some(TripReason::CalibrationDrift)
            } else {
                None
            };
            if let Some(r) = reason {
                sup.breaker_open.store(true, Ordering::Release);
                self.trips.push((now_ns, r));
                self.below_since_bucket = None;
            }
        } else {
            let b = self.bucket(now_ns);
            if f < self.p.f_re_q16 && !drift_bad {
                let since = *self.below_since_bucket.get_or_insert(b);
                if b >= since + self.p.buckets as u64 {
                    sup.breaker_open.store(false, Ordering::Release);
                    self.below_since_bucket = None;
                }
            } else {
                self.below_since_bucket = None;
            }
        }
    }
}
