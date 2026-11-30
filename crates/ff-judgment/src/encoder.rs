//! Owned encoder, reference backend v1 (Family 1 primary provider slot).
//!
//! Encoder-only and non-autoregressive: one forward pass over all flows in a frame.
//! Per flow: embed (6 → H, int8 weights, i32 accumulate) → add a frame context vector (mean of
//! all flow embeddings; the attention-free stand-in for self-attention) → ReLU → linear head →
//! table sigmoid → Q16 score; label = score ≥ threshold.
//!
//! This is the integer reference architecture that the trained 2–8 layer transformer (served via
//! ONNX Runtime/TensorRT in production) replaces behind the same [`JudgmentProvider`] trait.
//! Weights are `[TS]`: they arrive as a [`Weights`] blob from the sealed store.

use ff_judgment_api::*;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weights {
    pub hidden: usize,
    /// hidden × FEATURES, int8, row-major.
    pub w_embed: Vec<i8>,
    pub b_embed: Vec<i32>,
    /// Context mixing weight, Q8 (256 = 1.0).
    pub ctx_q8: i32,
    pub w_head: Vec<i8>,
    pub b_head: i32,
    /// Right shift applied to the head logit before the sigmoid table (scale).
    pub head_shift: u32,
    pub label_threshold_q16: u16,
}

pub struct OwnedEncoder {
    pub version: ModelVersion,
    pub w: Weights,
    pub deadline: Duration,
}

/// σ(x) for x in [-8, 8) at 1/16 steps, Q16. Built from integer arithmetic only (a rational
/// approximation evaluated once), so every host produces the same table.
pub fn sigmoid_table() -> [u16; 256] {
    // σ(x) ≈ 0.5 + x/(2·(1+|x|)) · k-correction is too coarse; use e^x via a fixed-point series.
    let mut t = [0u16; 256];
    for (i, v) in t.iter_mut().enumerate() {
        let x_q16: i64 = ((i as i64) - 128) * 4096; // x = (i-128)/16 in Q16
        let e = exp_q16(-x_q16.abs()); // e^{-|x|} in Q16, <= 1
        let s = (65_536i64 << 16) / (65_536 + e); // 1/(1+e^{-|x|}) in Q16
        let s = if x_q16 >= 0 { s } else { 65_536 - s };
        *v = s.clamp(0, 65_535) as u16;
    }
    t
}

/// e^{x} for x ≤ 0 in Q16 via range reduction (e^x = (e^{x/2^k})^{2^k}) and a 6-term series.
fn exp_q16(x_q16: i64) -> i64 {
    let k = 6;
    let y = x_q16 >> k; // x / 64
    let mut term: i64 = 65_536;
    let mut sum: i64 = 65_536;
    for n in 1..=6 {
        term = term * y / (n * 65_536);
        sum += term;
    }
    let mut r = sum;
    for _ in 0..k {
        r = r * r / 65_536;
    }
    r.max(0)
}

impl OwnedEncoder {
    pub fn score(&self, flows: &[FlowFeatures], table: &[u16; 256]) -> Vec<u16> {
        let h = self.w.hidden;
        let emb: Vec<Vec<i32>> = flows
            .iter()
            .map(|fl| {
                (0..h)
                    .map(|j| {
                        let row = &self.w.w_embed[j * FEATURES..(j + 1) * FEATURES];
                        row.iter()
                            .zip(fl.f)
                            .map(|(&w, x)| w as i32 * (x as i32 >> 8))
                            .sum::<i32>()
                            + self.w.b_embed[j]
                    })
                    .collect()
            })
            .collect();
        let n = emb.len().max(1) as i64;
        let ctx: Vec<i32> = (0..h)
            .map(|j| (emb.iter().map(|e| e[j] as i64).sum::<i64>() / n) as i32)
            .collect();
        emb.iter()
            .map(|e| {
                let logit: i64 = (0..h)
                    .map(|j| {
                        let a =
                            (e[j] as i64 + ((ctx[j] as i64 * self.w.ctx_q8 as i64) >> 8)).max(0); // ReLU
                        a * self.w.w_head[j] as i64
                    })
                    .sum::<i64>()
                    + self.w.b_head as i64;
                let idx = ((logit >> self.w.head_shift) + 128).clamp(0, 255) as usize;
                table[idx]
            })
            .collect()
    }
}

impl JudgmentProvider for OwnedEncoder {
    fn id(&self) -> ProviderId {
        OWNED_ENCODER
    }
    fn pinned_version(&self) -> ModelVersion {
        self.version
    }
    fn deadline(&self) -> Duration {
        self.deadline
    }
    fn evaluate(&self, frame: &SnapshotFrame) -> Result<RawVerdicts, ProviderError> {
        frame.validate().map_err(ProviderError::BadFrame)?;
        let t = sigmoid_table();
        let scores = self.score(&frame.flows, &t);
        let verdicts = frame
            .flows
            .iter()
            .zip(scores)
            .map(|(fl, s)| RawVerdict {
                key: fl.key,
                score_q16: s,
                label: (s >= self.w.label_threshold_q16) as u8,
                label_conf_q16: (32_768 + (s.abs_diff(self.w.label_threshold_q16) as u32) / 2)
                    .min(65_535) as u16,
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
    fn sigmoid_table_shape() {
        let t = sigmoid_table();
        assert!(
            (32_700..=32_840).contains(&t[128]),
            "σ(0) ≈ 0.5, got {}",
            t[128]
        );
        assert!(t.windows(2).all(|w| w[0] <= w[1]), "monotone");
        assert!(t[0] < 30 && t[255] > 65_500);
        // σ(1) = 0.7311 -> 47_911 in Q16
        assert!(t[144].abs_diff(47_911) < 200, "σ(1) got {}", t[144]);
    }
}
