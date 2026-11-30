//! `ffd-f3-limiter` (Arch §6.11, invariant I2). Depends only on `ff-types`; the lint fails the
//! build if this crate gains any dependency on aggregation, modulation or judgment code.
//!
//! Input: a proposed parameter S̃ (signed, ticks × 2^16). Output: S_t clamped to [S_min, S_max]
//! and to a step of ±ρ·Δ from the last output, stored as `Anchored<S_t>` expiring 2–4 × Δ_b
//! after capture. In shadow mode the value is only logged: [`ShadowOnly`] has no conversion into
//! anything the state machine accepts.

use ff_types::{AnchorError, Anchored};

#[derive(Clone, Copy, Debug)]
pub struct LimiterParams {
    pub s_min: i64,
    pub s_max: i64,
    /// Max change per update (ρ·Δ), same units as S.
    pub step_max: i64,
    pub delta_b_ns: u64,
    /// Expiry multiple of Δ_b, 2..=4.
    pub expiry_mult: u64,
}

/// Marker for shadow-mode output. Deliberately no `Into`/`From` for any live parameter type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowOnly(pub Anchored<i64>);

pub struct Limiter {
    p: LimiterParams,
    last: i64,
    pub log: Vec<(u64, i64, i64)>,
}

impl Limiter {
    pub fn new(p: LimiterParams, initial: i64) -> Self {
        assert!(p.s_min <= p.s_max && p.step_max >= 0 && (2..=4).contains(&p.expiry_mult));
        Self {
            p,
            last: initial.clamp(p.s_min, p.s_max),
            log: Vec::new(),
        }
    }

    pub fn limit(
        &mut self,
        proposed: i64,
        captured_at_ns: u64,
        now_ns: u64,
    ) -> Result<ShadowOnly, AnchorError> {
        let stepped = proposed.clamp(self.last - self.p.step_max, self.last + self.p.step_max);
        let s = stepped.clamp(self.p.s_min, self.p.s_max);
        let a = Anchored::new(
            s,
            captured_at_ns,
            self.p.expiry_mult * self.p.delta_b_ns,
            now_ns,
        )?;
        self.last = s;
        self.log.push((captured_at_ns, proposed, s));
        Ok(ShadowOnly(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clamps_bounds_step_and_expiry() {
        let mut l = Limiter::new(
            LimiterParams {
                s_min: -100,
                s_max: 100,
                step_max: 30,
                delta_b_ns: 1_000,
                expiry_mult: 3,
            },
            0,
        );
        assert_eq!(l.limit(1_000, 0, 10).unwrap().0.get(10), Ok(30));
        assert_eq!(l.limit(1_000, 1_000, 1_010).unwrap().0.get(1_010), Ok(60));
        for k in 2..10 {
            l.limit(1_000, k * 1_000, k * 1_000 + 1).unwrap();
        }
        assert_eq!(
            l.limit(1_000, 10_000, 10_001).unwrap().0.get(10_001),
            Ok(100),
            "S_max"
        );
        assert_eq!(
            l.limit(-1_000, 11_000, 11_001).unwrap().0.get(11_001),
            Ok(70),
            "step down"
        );
        let v = l.limit(70, 12_000, 12_001).unwrap();
        assert_eq!(
            v.0.get(15_000),
            Err(AnchorError::Expired),
            "expires 3 × Δ_b after capture"
        );
        // Arrived already stale: rejected, state unchanged.
        assert_eq!(l.limit(0, 0, 50_000), Err(AnchorError::ExpiredOnArrival));
    }

    /// Any proposal sequence (including adversarial ones) stays in bounds and rate-limited.
    #[test]
    fn invariant_under_arbitrary_input() {
        let p = LimiterParams {
            s_min: -500,
            s_max: 800,
            step_max: 25,
            delta_b_ns: 10,
            expiry_mult: 2,
        };
        let mut l = Limiter::new(p, 0);
        let mut x = 0x9E37u64;
        let mut prev = 0i64;
        for t in 1..20_000u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let proposed = (x as i64) >> 1;
            let s = l
                .limit(proposed, t * 10, t * 10)
                .unwrap()
                .0
                .get(t * 10)
                .unwrap();
            assert!(s >= p.s_min && s <= p.s_max && (s - prev).abs() <= p.step_max);
            prev = s;
        }
    }
}
