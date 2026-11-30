//! D5 multiplier, kept in its own crate (Arch §6.8, D14, OD-6).
//!
//! * DISPLAY AND SIMULATION ONLY until securities counsel review clears OD-6.
//! * Nothing in consensus, matching, credentials or settlement may depend on this crate;
//!   `ff-guardrail-lint --deps` enforces that from the workspace graph.
//! * Never cited in patent claims or appendices (D14).
//!
//! M = 0 if OIM < OIM_min; else 1 + (M_max − 1)·(OIM/100)·(LEC/100), stored as Q32.

use ff_sealed_config::SealedConfig;
use ff_types::{ScoreQ, Q32};

#[derive(Clone, Copy, Debug)]
pub struct MultiplierParams {
    /// [TS]
    pub oim_min_q: ScoreQ,
    /// [TS] Q32, must be >= 1.0.
    pub m_max_q32: Q32,
}

impl MultiplierParams {
    pub fn from_sealed(c: &SealedConfig) -> Option<Self> {
        let p = Self {
            oim_min_q: ScoreQ(c.get("oim_min_q") as u32),
            m_max_q32: Q32(c.get("m_max_q32")),
        };
        (p.m_max_q32 >= Q32::ONE && p.oim_min_q <= ScoreQ::MAX).then_some(p)
    }
}

/// Marker that a value is for display/simulation. There is deliberately no conversion to a
/// payable amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimulatedMultiplier(pub Q32);

pub fn multiplier(oim: ScoreQ, lec: ScoreQ, p: &MultiplierParams) -> SimulatedMultiplier {
    if oim < p.oim_min_q {
        return SimulatedMultiplier(Q32(0));
    }
    let (o, l) = (oim.0.min(1_000_000) as u128, lec.0.min(1_000_000) as u128);
    let span = (p.m_max_q32.0 - Q32::ONE.0) as u128;
    let bonus = span * o * l / 1_000_000_000_000;
    SimulatedMultiplier(Q32(Q32::ONE.0 + bonus as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    // ff:allow-synthetic: synthetic values only.
    fn p() -> MultiplierParams {
        MultiplierParams {
            oim_min_q: ScoreQ(500_000),
            m_max_q32: Q32(3 << 31),
        }
    } // ff:allow-synthetic

    #[test]
    fn below_floor_is_zero() {
        assert_eq!(multiplier(ScoreQ(499_999), ScoreQ::MAX, &p()).0, Q32(0));
    }
    #[test]
    fn bounded_by_m_max() {
        assert_eq!(multiplier(ScoreQ::MAX, ScoreQ::MAX, &p()).0, p().m_max_q32);
        assert_eq!(multiplier(ScoreQ(500_000), ScoreQ(0), &p()).0, Q32::ONE);
    }
    #[test]
    fn midpoint() {
        // 1 + (1.5 - 1) * 1.0 * 0.5 = 1.25
        assert_eq!(
            multiplier(ScoreQ::MAX, ScoreQ(500_000), &p()).0,
            Q32(Q32::ONE.0 + (1 << 30))
        );
    }
}
