//! Non-blocking model and configuration replacement (Arch §6.1 hot-swap, Family 1).
//!
//! * A candidate is loaded and validated in a standby slot off the hot path (ECE, Brier,
//!   high-score agreement with the active model, evaluation latency under D).
//! * Activation publishes an immutable value with one atomic pointer swap (`arc-swap`); readers
//!   never lock and never wait.
//! * The prior value stays resident for rollback for a retention period.
//! * Superseded values are freed only after every registered hot thread has passed an epoch mark
//!   newer than the swap (explicit epoch grace on top of reference counting, so a hot thread is
//!   never the one that frees memory).

use arc_swap::ArcSwap;
use std::sync::atomic::{AtomicU64, Ordering::*};
use std::sync::{Arc, Mutex};

pub struct HotThreadMark(AtomicU64);
impl HotThreadMark {
    /// Hot threads call this once per loop iteration (one relaxed store).
    #[inline]
    pub fn pass(&self, epoch: u64) {
        self.0.store(epoch, Release);
    }
}

pub struct ConfigCell<T> {
    current: ArcSwap<T>,
    epoch: AtomicU64,
    marks: Mutex<Vec<Arc<HotThreadMark>>>,
    retired: Mutex<Vec<(u64, u64, Arc<T>)>>, // (retire epoch, retire time, value)
    prior: Mutex<Option<Arc<T>>>,
    pub freed: AtomicU64,
}

impl<T> ConfigCell<T> {
    pub fn new(v: T) -> Self {
        Self {
            current: ArcSwap::from_pointee(v),
            epoch: AtomicU64::new(1),
            marks: Mutex::new(Vec::new()),
            retired: Mutex::new(Vec::new()),
            prior: Mutex::new(None),
            freed: AtomicU64::new(0),
        }
    }

    /// Registered once per hot thread at startup (off the hot path).
    pub fn register(&self) -> Arc<HotThreadMark> {
        let m = Arc::new(HotThreadMark(AtomicU64::new(self.epoch.load(Acquire))));
        self.marks.lock().expect("marks").push(m.clone());
        m
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Acquire)
    }

    /// Hot-path read: lock-free, wait-free in the common case.
    #[inline]
    pub fn load(&self) -> arc_swap::Guard<Arc<T>> {
        self.current.load()
    }

    /// Owned handle for long-running off-path work (keeps the value alive across a cycle).
    pub fn load_full(&self) -> Arc<T> {
        self.current.load_full()
    }

    /// Activation: one atomic swap. Keeps the old value as the rollback target.
    pub fn activate(&self, v: Arc<T>, now_ns: u64) {
        let old = self.current.swap(v);
        let e = self.epoch.fetch_add(1, AcqRel) + 1;
        if let Some(p) = self.prior.lock().expect("prior").replace(old) {
            self.retired.lock().expect("retired").push((e, now_ns, p));
        }
    }

    /// Restore the prior value (if still resident).
    pub fn rollback(&self, now_ns: u64) -> bool {
        let Some(p) = self.prior.lock().expect("prior").take() else {
            return false;
        };
        let old = self.current.swap(p);
        let e = self.epoch.fetch_add(1, AcqRel) + 1;
        self.retired.lock().expect("retired").push((e, now_ns, old));
        true
    }

    /// Off-path reclamation: drop retired values whose epoch every hot thread has passed and whose
    /// retention has elapsed.
    pub fn reclaim(&self, now_ns: u64, retention_ns: u64) -> usize {
        let min_mark = self
            .marks
            .lock()
            .expect("marks")
            .iter()
            .map(|m| m.0.load(Acquire))
            .min()
            .unwrap_or(u64::MAX);
        let mut r = self.retired.lock().expect("retired");
        let before = r.len();
        r.retain(|(e, t, _)| !(min_mark > *e && now_ns >= t + retention_ns));
        let n = before - r.len();
        self.freed.fetch_add(n as u64, Relaxed);
        n
    }

    pub fn retired_len(&self) -> usize {
        self.retired.lock().expect("retired").len()
    }
}

/// Standby validation thresholds (offline). Values are `[TS]` as tuned.
#[derive(Clone, Copy, Debug)]
pub struct Acceptance {
    pub ece_max_ppm: u32,
    pub brier_max_ppm: u32,
    pub agreement_min_q16: u32,
    pub p99_max_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejected {
    Ece(u32),
    Brier(u32),
    Agreement(u32),
    Latency(u64),
    BadCalibration,
}

#[derive(Clone, Copy, Debug)]
pub struct CandidateReport {
    pub ece_ppm: u32,
    pub brier_ppm: u32,
    pub high_score_agreement_q16: u32,
    pub p99_ns: u64,
    pub calibration_ok: bool,
}

pub fn accept(r: &CandidateReport, a: &Acceptance) -> Result<(), Rejected> {
    if !r.calibration_ok {
        return Err(Rejected::BadCalibration);
    }
    if r.ece_ppm > a.ece_max_ppm {
        return Err(Rejected::Ece(r.ece_ppm));
    }
    if r.brier_ppm > a.brier_max_ppm {
        return Err(Rejected::Brier(r.brier_ppm));
    }
    if r.high_score_agreement_q16 < a.agreement_min_q16 {
        return Err(Rejected::Agreement(r.high_score_agreement_q16));
    }
    if r.p99_ns > a.p99_max_ns {
        return Err(Rejected::Latency(r.p99_ns));
    }
    Ok(())
}
