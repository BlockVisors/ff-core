//! Model-version-specific calibration (Platt or isotonic) and calibration metrics.
//! Tables are `[TS]` in production; they are loaded per model_version.

use crate::encoder::sigmoid_table;
use ff_crucible_score::{ece_ppm_bins, Prediction};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Calibration {
    /// p = σ(a·s + b); `a_q8` and `b_q16` are signed, s in Q16. Evaluated through the sigmoid table.
    Platt {
        a_q8: i32,
        b_q16: i32,
    },
    /// Step function: (upper score bound inclusive, calibrated Q16), ascending by bound.
    Isotonic(Vec<(u16, u16)>),
    Identity,
}

impl Calibration {
    pub fn apply(&self, s: u16, table: &[u16; 256]) -> u16 {
        match self {
            Calibration::Identity => s,
            Calibration::Platt { a_q8, b_q16 } => {
                let x_q16 = ((s as i64 * *a_q8 as i64) >> 8) + *b_q16 as i64;
                let idx = ((x_q16 >> 12) + 128).clamp(0, 255) as usize; // 1/16 steps
                table[idx]
            }
            Calibration::Isotonic(steps) => steps
                .iter()
                .find(|(ub, _)| s <= *ub)
                .map_or_else(|| steps.last().map_or(s, |x| x.1), |x| x.1),
        }
    }
    pub fn validate(&self) -> bool {
        match self {
            Calibration::Isotonic(v) => {
                !v.is_empty() && v.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1)
            }
            _ => true,
        }
    }
}

/// Brier score in ppm: mean (p − y)².
pub fn brier_ppm(preds: &[(u16, bool)]) -> u32 {
    if preds.is_empty() {
        return 1_000_000;
    }
    let sum: u128 = preds
        .iter()
        .map(|&(p, y)| {
            let d = (p as i128) - if y { 65_536 } else { 0 };
            (d * d) as u128
        })
        .sum();
    (sum * 1_000_000 / (preds.len() as u128 * 65_536 * 65_536)) as u32
}

/// ECE in ppm over (calibrated probability, outcome), reusing the Crucible fixed-point ECE.
/// The probability is P(label = 1); confidence and correctness follow from the predicted label.
pub fn ece(preds: &[(u16, bool)], bins: u32) -> u32 {
    let p: Vec<Prediction> = preds
        .iter()
        .map(|&(q, y)| {
            let pred1 = q >= 32_768;
            let conf = if pred1 { q as u32 } else { 65_536 - q as u32 };
            Prediction {
                conf_q16: conf,
                correct: pred1 == y,
            }
        })
        .collect();
    ece_ppm_bins(&p, bins)
}

pub fn table() -> [u16; 256] {
    sigmoid_table()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isotonic_and_platt() {
        let t = table();
        let iso = Calibration::Isotonic(vec![(10_000, 1_000), (40_000, 20_000), (65_535, 60_000)]);
        assert!(iso.validate());
        assert_eq!(iso.apply(5, &t), 1_000);
        assert_eq!(iso.apply(40_000, &t), 20_000);
        assert_eq!(iso.apply(50_000, &t), 60_000);
        assert!(!Calibration::Isotonic(vec![(5, 9), (4, 10)]).validate());
        // a = 0, b = 0 -> σ(0) ≈ 0.5
        assert!(
            Calibration::Platt { a_q8: 0, b_q16: 0 }
                .apply(60_000, &t)
                .abs_diff(32_768)
                < 200
        );
    }
    #[test]
    fn brier_bounds() {
        assert_eq!(brier_ppm(&[(65_535, true), (0, false)]), 0);
        assert_eq!(brier_ppm(&[(0, true)]), 1_000_000);
        assert_eq!(brier_ppm(&[(32_768, true)]), 250_000);
    }
}
