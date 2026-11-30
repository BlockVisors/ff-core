//! Integer fixed-point types (invariant I7). Canonical payloads, scores, balances and prices
//! never use floating point.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PriceTicks(pub u64);
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Qty(pub u64);

/// Unsigned Q16 fraction: value / 2^16. `Q16::ONE` = 65536 does not fit u16, so it is u32-backed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Q16(pub u32);
impl Q16 {
    pub const ONE: Q16 = Q16(1 << 16);
    pub const fn from_ratio(num: u64, den: u64) -> Option<Q16> {
        if den == 0 || num > den {
            return None;
        }
        Some(Q16(((num as u128) << 16).div_euclid(den as u128) as u32))
    }
}

/// Unsigned Q32.32.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Q32(pub u64);
impl Q32 {
    pub const ONE: Q32 = Q32(1 << 32);
}

/// A score in ten-thousandths of a point on a 0–100 scale: 0..=1_000_000 (Arch §6.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScoreQ(pub u32);
impl ScoreQ {
    pub const MAX: ScoreQ = ScoreQ(1_000_000);
    /// Down-convert to payload format 1 (hundredths: 0..=10_000), floor. See docs/phase-0-gate-report.md, item C1.
    pub const fn to_payload_hundredths(self) -> u32 {
        self.0 / 100
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn q16_ratio() {
        assert_eq!(Q16::from_ratio(1, 2), Some(Q16(32768)));
        assert_eq!(Q16::from_ratio(1, 1), Some(Q16::ONE));
        assert_eq!(Q16::from_ratio(2, 1), None);
        assert_eq!(Q16::from_ratio(1, 0), None);
    }
    #[test]
    fn score_down_conversion() {
        assert_eq!(ScoreQ(942_099).to_payload_hundredths(), 9420);
    }
}
