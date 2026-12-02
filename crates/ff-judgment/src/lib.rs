//! `ffd-judgment`: the warm path of Family 1 (Arch §6.1, §6.2). Off the hot path by construction:
//! nothing in `ff-seq`, `ff-book`, `ff-replica`, `ff-ingress` or `ff-hardgate` depends on this crate
//! (lint-enforced). Its only output into the platform is the single verdict writer.
//!
//! Pipeline per cycle Δ: snapshot frame → provider (primary, else deterministic baseline) →
//! calibrator (per model_version) → hysteresis (per key) → single writer
//! (`expires_at = snapshot_time + TTL`). The supervisor watches the quarantine fraction,
//! calibration drift and clock regressions, and flips the breaker / clock-invalid words that
//! `admit()` reads.

pub mod calib;
pub mod encoder;
pub mod hysteresis;
pub mod shadow;
pub mod supervisor;
pub mod swap;
pub mod writer;
