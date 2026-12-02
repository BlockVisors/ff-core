//! Judgment provider interface (Arch §6.2). Runs in the warm-path process `ffd-judgment`, never on
//! the hot path and never inside the replicated state machine (invariant I1).
//!
//! Provider outputs reach the platform through exactly two doors: the Family 1 single verdict
//! writer, and JudgmentRecords sequenced in the Family 2 log. This crate defines neither door; it
//! only defines what a provider is and the frame it reads.
//!
//! Frames are numeric and non-identifying: flow keys are salted pseudonyms, never account ids or
//! client refs, and a frame is capped at [`MAX_TOKENS`] quantized tokens.

use std::time::Duration;

/// Hard cap on quantized tokens per snapshot frame.
pub const MAX_TOKENS: usize = 400;
/// Features per flow in frame v1 (one token each).
pub const FEATURES: usize = 6;
/// Frame v1 header tokens (capture time, flow count, baseline flag, reserved).
pub const HEADER_TOKENS: usize = 4;
/// Flows that fit under the cap: (400 - 4) / (1 key token + 6 features) = 56.
pub const MAX_FLOWS: usize = (MAX_TOKENS - HEADER_TOKENS) / (1 + FEATURES);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProviderId(pub u32);
pub const OWNED_ENCODER: ProviderId = ProviderId(1);
pub const DETERMINISTIC_BASELINE: ProviderId = ProviderId(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModelVersion(pub u32);

/// One flow in a snapshot: a pseudonymous key and Q16 features from the pre-filter counters.
/// Feature meaning is `[TS]`; v1 order: rate, burst, cancel ratio, size dispersion, price
/// aggressiveness, counterparty concentration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowFeatures {
    pub key: u64,
    pub f: [u16; FEATURES],
}

/// Snapshot of the top-K flows plus a random baseline sample, stamped with capture time t_s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotFrame {
    pub snapshot_time_ns: u64,
    pub flows: Vec<FlowFeatures>,
    pub baseline_flows: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    TooManyTokens { tokens: usize },
}

impl SnapshotFrame {
    pub fn tokens(&self) -> usize {
        HEADER_TOKENS + self.flows.len() * (1 + FEATURES)
    }
    /// Rejects frames over the token cap (the aggregator must truncate before sending).
    pub fn validate(&self) -> Result<(), FrameError> {
        let t = self.tokens();
        if t > MAX_TOKENS {
            Err(FrameError::TooManyTokens { tokens: t })
        } else {
            Ok(())
        }
    }
}

/// Raw (uncalibrated) per-key output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawVerdict {
    pub key: u64,
    pub score_q16: u16,
    pub label: u8,
    pub label_conf_q16: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawVerdicts {
    pub provider: ProviderId,
    pub model_version: ModelVersion,
    pub snapshot_time_ns: u64,
    pub verdicts: Vec<RawVerdict>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderError {
    Unavailable,
    DeadlineExceeded,
    BadFrame(FrameError),
    Internal(String),
}

pub trait JudgmentProvider: Send + Sync {
    fn id(&self) -> ProviderId;
    /// Keys thresholds and calibration tables.
    fn pinned_version(&self) -> ModelVersion;
    /// D for this provider. The verdict TTL must be at least (m+1)·Δ + D.
    fn deadline(&self) -> Duration;
    fn evaluate(&self, frame: &SnapshotFrame) -> Result<RawVerdicts, ProviderError>;
}

/// Always-available rule-based fallback over pre-filter features (Arch §6.2 table, row 3).
/// Score = weighted mean of features, all integer. Weights are `[TS]` in production; this
/// crate takes them as constructor input.
pub struct DeterministicBaseline {
    pub version: ModelVersion,
    pub weights_q16: [u32; FEATURES],
    pub label_threshold_q16: u16,
}

impl JudgmentProvider for DeterministicBaseline {
    fn id(&self) -> ProviderId {
        DETERMINISTIC_BASELINE
    }
    fn pinned_version(&self) -> ModelVersion {
        self.version
    }
    fn deadline(&self) -> Duration {
        Duration::from_millis(1)
    }
    fn evaluate(&self, frame: &SnapshotFrame) -> Result<RawVerdicts, ProviderError> {
        frame.validate().map_err(ProviderError::BadFrame)?;
        let wsum: u64 = self
            .weights_q16
            .iter()
            .map(|&w| w as u64)
            .sum::<u64>()
            .max(1);
        let verdicts = frame
            .flows
            .iter()
            .map(|fl| {
                let s: u64 =
                    fl.f.iter()
                        .zip(self.weights_q16)
                        .map(|(&x, w)| x as u64 * w as u64)
                        .sum::<u64>()
                        / wsum;
                let score = s.min(u16::MAX as u64) as u16;
                let label = (score >= self.label_threshold_q16) as u8;
                // Confidence grows with distance from the threshold.
                let conf = (32_768 + (score.abs_diff(self.label_threshold_q16) as u32) / 2)
                    .min(65_535) as u16;
                RawVerdict {
                    key: fl.key,
                    score_q16: score,
                    label,
                    label_conf_q16: conf,
                }
            })
            .collect();
        Ok(RawVerdicts {
            provider: self.id(),
            model_version: self.version,
            snapshot_time_ns: frame.snapshot_time_ns,
            verdicts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_cap() {
        assert_eq!(MAX_FLOWS, 56);
        let f = SnapshotFrame {
            snapshot_time_ns: 1,
            flows: vec![
                FlowFeatures {
                    key: 1,
                    f: [0; FEATURES]
                };
                MAX_FLOWS
            ],
            baseline_flows: 8,
        };
        assert!(f.validate().is_ok());
        let g = SnapshotFrame {
            flows: vec![
                FlowFeatures {
                    key: 1,
                    f: [0; FEATURES]
                };
                MAX_FLOWS + 1
            ],
            ..f
        };
        assert_eq!(g.validate(), Err(FrameError::TooManyTokens { tokens: 403 }));
    }
    #[test]
    fn baseline_is_deterministic() {
        let b = DeterministicBaseline {
            version: ModelVersion(1),
            weights_q16: [1; FEATURES],
            label_threshold_q16: 40_000,
        };
        let f = SnapshotFrame {
            snapshot_time_ns: 5,
            flows: vec![
                FlowFeatures {
                    key: 9,
                    f: [50_000; FEATURES],
                },
                FlowFeatures {
                    key: 8,
                    f: [1_000; FEATURES],
                },
            ],
            baseline_flows: 0,
        };
        let r = b.evaluate(&f).unwrap();
        assert_eq!(r, b.evaluate(&f).unwrap());
        assert_eq!(r.verdicts[0].label, 1);
        assert_eq!(r.verdicts[1].label, 0);
    }
}
