//! Ingress and packet quarantine (Arch §6.1, Family 1). Phase 1 scope: static verdicts.
//!
//! * [`PreFilter`]: fixed-capacity, open-addressed, time-bucketed rolling counters. No allocation
//!   after construction. Produces `s_pre` (Q16) with hard (quarantine) and soft (delay) thresholds.
//! * [`VerdictTable`]: preallocated 64-byte entries (eight atomic words, §7.2 field set), one
//!   writer, lock-free seqlock readers with bounded probes and bounded retries. A torn read is
//!   treated as expired. Expiry is capture-anchored: `expires_at = snapshot_time + TTL`.
//! * [`admit`]: the disposition rule. It never waits on a model: no fresh verdict means the
//!   deterministic fallback.
//! * [`QuarantineRing`]: per-thread ring with a configurable overflow policy and counters.
//!
//! The classifier sidecar, calibrator, hysteresis engine, supervisor and hot-swap arrive in
//! Phase 2. The hard-limit gate is a separate process (`ff-hardgate`) with no code dependency here.

pub mod prefilter;
pub mod quarantine;
pub mod verdict;

pub use prefilter::{PreFilter, PreFilterParams};
pub use quarantine::{Overflow, QuarantineRing};
pub use verdict::{Hysteresis, Lookup, VerdictTable, VerdictWrite, GLOBAL_KEY};

use core::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Forward,
    Delay,
    Quarantine,
    /// No fresh verdict: deterministic fallback (forward, soft rules only).
    Fallback,
}

/// Shared supervisor flags (one word each; flipped by the supervisor off the hot path).
#[derive(Default)]
pub struct Supervisor {
    pub breaker_open: AtomicBool,
    pub clock_invalid: AtomicBool,
}

/// Arch §6.1 item 4, in order: hard pre-filter → quarantine; CONFIRMED with breaker closed →
/// quarantine; no fresh verdict → fallback; WATCH/RELEASING or soft → delay; else forward.
pub fn admit(
    s_pre_q16: u32,
    hard_q16: u32,
    soft_q16: u32,
    table: &VerdictTable,
    sup: &Supervisor,
    sender: u64,
    target: u64,
    now_ns: u64,
) -> Disposition {
    if s_pre_q16 >= hard_q16 {
        return Disposition::Quarantine;
    }
    let clock_ok = !sup.clock_invalid.load(Ordering::Acquire);
    let breaker_open = sup.breaker_open.load(Ordering::Acquire);
    let mut any_fresh = false;
    let mut watch = false;
    for key in [sender, target, GLOBAL_KEY] {
        if key == 0 && key != GLOBAL_KEY {
            continue;
        }
        if let Lookup::Fresh(v) = table.lookup(key, now_ns) {
            if !clock_ok {
                break;
            } // clock regression: every entry is treated expired
            any_fresh = true;
            match v.hysteresis {
                Hysteresis::Confirmed if !breaker_open => return Disposition::Quarantine,
                Hysteresis::Watch | Hysteresis::Releasing => watch = true,
                _ => {}
            }
        }
    }
    if !any_fresh || !clock_ok {
        return if s_pre_q16 >= soft_q16 {
            Disposition::Delay
        } else {
            Disposition::Fallback
        };
    }
    if watch || s_pre_q16 >= soft_q16 {
        Disposition::Delay
    } else {
        Disposition::Forward
    }
}
