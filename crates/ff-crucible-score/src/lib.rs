//! Fixed-point Crucible scoring (Arch §6.8). Integer arithmetic only (I7): every result is an
//! exact floor of a rational, so identical inputs give identical bytes on every machine.
//!
//! Scales:
//! * ECE in parts per million, `0..=1_000_000`.
//! * OIM and LEC as [`ScoreQ`]: ten-thousandths of a point on 0–100, `0..=1_000_000`.
//!
//! Parameters marked `[TS]` arrive through [`ScoringParams::from_sealed`]; nothing here holds a value.

use ff_sealed_config::SealedConfig;
use ff_types::ScoreQ;

pub const PPM: u128 = 1_000_000;

/// One probabilistic output: predicted label, its confidence in Q16, and whether it was correct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prediction {
    pub conf_q16: u32,
    pub correct: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoringParams {
    /// [TS] equal-count bins M, 10..=20.
    pub ece_bins: u32,
    /// [TS] small-sample threshold.
    pub n_min: u64,
    /// [TS] small-sample bound constant: bound = c / sqrt(N) in ppm.
    pub ece_bound_c_q6: u64,
    /// [TS] LEC weights, Q16, must sum to 65536.
    pub w1_q16: u32,
    pub w2_q16: u32,
    /// [TS] LEC ratio cap, Q16, > 0.
    pub r_max_q16: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParamError {
    BinsOutOfRange,
    WeightsDoNotSumToOne,
    ZeroRatioCap,
}

impl ScoringParams {
    pub fn from_sealed(c: &SealedConfig) -> Result<Self, ParamError> {
        let p = Self {
            ece_bins: c.get("ece_bins") as u32,
            n_min: c.get("n_min"),
            ece_bound_c_q6: c.get("ece_bound_c_q6"),
            w1_q16: c.get("w1_q16") as u32,
            w2_q16: c.get("w2_q16") as u32,
            r_max_q16: c.get("r_max_q16"),
        };
        p.validate()?;
        Ok(p)
    }
    pub fn validate(&self) -> Result<(), ParamError> {
        if !(10..=20).contains(&self.ece_bins) {
            return Err(ParamError::BinsOutOfRange);
        }
        if self.w1_q16 as u64 + self.w2_q16 as u64 != 1 << 16 {
            return Err(ParamError::WeightsDoNotSumToOne);
        }
        if self.r_max_q16 == 0 {
            return Err(ParamError::ZeroRatioCap);
        }
        Ok(())
    }
}

/// Equal-count-bin ECE in ppm, rounded UP (conservative), plus the small-sample bound when
/// `N < n_min`. Empty input yields the maximum (1_000_000): no evidence of calibration.
///
/// ECE = Σ_b (n_b/N)·|acc_b − conf_b| = Σ_b |correct_b·2^16 − Σ conf_b| / (N·2^16).
/// Predictions are ordered by (conf, original index), a total order, so binning is deterministic.
/// Bin sizes: ⌊N/M⌋ each, the first N mod M bins get one extra. If N < M, there are N bins of one.
pub fn ece_ppm(preds: &[Prediction], p: &ScoringParams) -> u32 {
    let n = preds.len() as u128;
    if n == 0 {
        return PPM as u32;
    }
    let mut idx: Vec<usize> = (0..preds.len()).collect();
    idx.sort_by_key(|&i| (preds[i].conf_q16, i));
    let m = (p.ece_bins as u128).min(n);
    let (base, extra) = (n / m, n % m);
    let mut num: u128 = 0; // Σ |correct_b·2^16 − Σconf_b|
    let mut cursor = 0usize;
    for b in 0..m {
        let size = (base + u128::from(b < extra)) as usize;
        let (mut correct, mut conf) = (0u128, 0u128);
        for &i in &idx[cursor..cursor + size] {
            correct += preds[i].correct as u128;
            conf += preds[i].conf_q16.min(1 << 16) as u128;
        }
        num += (correct << 16).abs_diff(conf);
        cursor += size;
    }
    let den = n << 16;
    let mut ece = (num * PPM).div_ceil(den);
    if (n as u64) < p.n_min {
        ece += (p.ece_bound_c_q6 as u128).div_ceil(isqrt(n as u64) as u128);
    }
    ece.min(PPM) as u32
}

/// Equal-count-bin ECE in ppm (rounded up) without the small-sample bound. Used for monitoring
/// (warm-path calibration drift), where no Crucible parameters apply.
pub fn ece_ppm_bins(preds: &[Prediction], bins: u32) -> u32 {
    let n = preds.len() as u128;
    if n == 0 {
        return PPM as u32;
    }
    let mut idx: Vec<usize> = (0..preds.len()).collect();
    idx.sort_by_key(|&i| (preds[i].conf_q16, i));
    let m = (bins.max(1) as u128).min(n);
    let (base, extra) = (n / m, n % m);
    let mut num: u128 = 0;
    let mut cursor = 0usize;
    for b in 0..m {
        let size = (base + u128::from(b < extra)) as usize;
        let (mut correct, mut conf) = (0u128, 0u128);
        for &i in &idx[cursor..cursor + size] {
            correct += preds[i].correct as u128;
            conf += preds[i].conf_q16.min(1 << 16) as u128;
        }
        num += (correct << 16).abs_diff(conf);
        cursor += size;
    }
    ((num * PPM).div_ceil(n << 16)).min(PPM) as u32
}

/// Integer square root (floor).
pub fn isqrt(x: u64) -> u64 {
    if x < 2 {
        return x;
    }
    let mut lo = 1u64;
    let mut hi = 1u64 << 32;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if (mid as u128) * (mid as u128) <= x as u128 {
            lo = mid
        } else {
            hi = mid
        }
    }
    lo
}

/// OIM = 0 on any critical failure; else 100·(N_pass/N_total)·(1 − ECE). Floor.
pub fn oim(n_pass: u64, n_total: u64, ece_ppm: u32, critical_failed: bool) -> ScoreQ {
    if critical_failed || n_total == 0 || n_pass > n_total {
        return ScoreQ(0);
    }
    let one_minus = PPM - (ece_ppm as u128).min(PPM);
    let v = PPM * n_pass as u128 * one_minus / (n_total as u128 * PPM);
    ScoreQ(v as u32)
}

/// LEC = 100·[w₁·min(F_b/F_e, r_max) + w₂·min(M_b/M_e, r_max)] / r_max. Floor.
/// `F_b`, `M_b` are the reference baseline fuel and peak pages; `F_e`, `M_e` the entrant's.
/// A zero entrant measurement is treated as hitting the cap.
pub fn lec(f_base: u64, f_entrant: u64, m_base: u64, m_entrant: u64, p: &ScoringParams) -> ScoreQ {
    let ratio = |b: u64, e: u64| -> u128 {
        if e == 0 {
            return p.r_max_q16 as u128;
        }
        ((b as u128) << 16)
            .div_euclid(e as u128)
            .min(p.r_max_q16 as u128)
    };
    let sum =
        p.w1_q16 as u128 * ratio(f_base, f_entrant) + p.w2_q16 as u128 * ratio(m_base, m_entrant); // Q32
    let v = PPM * sum / ((p.r_max_q16 as u128) << 16);
    ScoreQ(v.min(PPM) as u32)
}

// ff:synthetic-begin (test module: synthetic parameter values only)
#[cfg(test)]
mod tests {
    use super::*;

    // ff:allow-synthetic: synthetic test values, not production parameters.
    fn synthetic() -> ScoringParams {
        ScoringParams {
            ece_bins: 10,
            n_min: 0,
            ece_bound_c_q6: 0,
            w1_q16: 32768,
            w2_q16: 32768,
            r_max_q16: 2 << 16,
        } // ff:allow-synthetic
    }

    #[test]
    fn perfectly_calibrated_is_zero() {
        // 10 bins of 4: conf 0.5, two of four correct.
        let preds: Vec<Prediction> = (0..40)
            .map(|i| Prediction {
                conf_q16: 32768,
                correct: i % 2 == 0,
            })
            .collect();
        assert_eq!(ece_ppm(&preds, &synthetic()), 0);
    }

    #[test]
    fn fully_overconfident_is_max() {
        let preds: Vec<Prediction> = (0..20)
            .map(|_| Prediction {
                conf_q16: 65536,
                correct: false,
            })
            .collect();
        assert_eq!(ece_ppm(&preds, &synthetic()), 1_000_000);
    }

    #[test]
    fn worked_example() {
        // 10 predictions at conf 0.9 (Q16 58982), 7 correct; M=10 -> 10 bins of 1.
        // Per bin |1·65536 − 58982| = 6554 (x7), |0 − 58982| = 58982 (x3). Σ = 45878 + 176946 = 222824.
        // ECE = 222824 / (10·65536) = 0.340002… -> ceil ppm 340003.
        let preds: Vec<Prediction> = (0..10)
            .map(|i| Prediction {
                conf_q16: 58982,
                correct: i < 7,
            })
            .collect();
        assert_eq!(ece_ppm(&preds, &synthetic()), 340_003);
    }

    #[test]
    fn binning_ignores_input_order() {
        let mut preds: Vec<Prediction> = (0..37)
            .map(|i| Prediction {
                conf_q16: (i * 1777 % 65536) as u32,
                correct: i % 3 == 0,
            })
            .collect();
        let a = ece_ppm(&preds, &synthetic());
        preds.reverse();
        // Reversal changes tie-breaks only among equal confs; none here, so bins are identical.
        assert_eq!(a, ece_ppm(&preds, &synthetic()));
    }

    #[test]
    fn small_sample_bound_only_increases() {
        let preds: Vec<Prediction> = (0..40)
            .map(|i| Prediction {
                conf_q16: 32768,
                correct: i % 2 == 0,
            })
            .collect();
        let p = ScoringParams {
            n_min: 100,
            ece_bound_c_q6: 600_000,
            ..synthetic()
        }; // ff:allow-synthetic
           // 600000 / isqrt(40)=6 -> 100000.
        assert_eq!(ece_ppm(&preds, &p), 100_000);
    }

    #[test]
    fn oim_rules() {
        assert_eq!(oim(18_842, 20_000, 21_400, false), ScoreQ(921_939)); // 94.21 x 0.9786 = 92.19390…
        assert_eq!(oim(20_000, 20_000, 0, true), ScoreQ(0));
        assert_eq!(oim(1, 0, 0, false), ScoreQ(0));
        assert_eq!(oim(5, 4, 0, false), ScoreQ(0));
    }

    #[test]
    fn lec_rules() {
        let p = synthetic();
        // Entrant matches baseline on both: ratio 1 each, r_max 2 -> 50.
        assert_eq!(lec(1000, 1000, 10, 10, &p), ScoreQ(500_000));
        // Entrant twice as efficient on both: capped at r_max -> 100.
        assert_eq!(lec(1000, 400, 10, 5, &p), ScoreQ(1_000_000));
        assert_eq!(lec(1000, 0, 10, 10, &p), ScoreQ(750_000));
    }

    #[test]
    fn param_validation() {
        assert_eq!(
            ScoringParams {
                ece_bins: 5,
                ..synthetic()
            }
            .validate(),
            Err(ParamError::BinsOutOfRange)
        ); // ff:allow-synthetic
        assert_eq!(
            ScoringParams {
                w2_q16: 1,
                ..synthetic()
            }
            .validate(),
            Err(ParamError::WeightsDoNotSumToOne)
        ); // ff:allow-synthetic
    }

    #[test]
    fn isqrt_exact() {
        for x in [0u64, 1, 2, 3, 4, 15, 16, 17, 99, 100, u64::MAX] {
            let r = isqrt(x) as u128;
            assert!(r * r <= x as u128 && (r + 1) * (r + 1) > x as u128);
        }
    }
}
// ff:synthetic-end
