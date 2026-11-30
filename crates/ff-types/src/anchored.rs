//! Capture-anchored expiry (invariant I5) with fail-closed consumption (I8).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorError {
    /// `t_exp <= now` at write time: the writer must discard it.
    ExpiredOnArrival,
    /// TTL overflowed the u64 nanosecond clock.
    Overflow,
    /// Consumer clock is before capture time (clock regression): fail closed.
    ClockRegression,
    Expired,
}

/// A value captured at `t_s` that expires at `t_s + ttl`, never at write or receipt time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchored<T> {
    value: T,
    captured_at_ns: u64,
    expires_at_ns: u64,
}

impl<T: Copy> Anchored<T> {
    /// Writer-side constructor: rejects anything already expired when it arrives.
    pub fn new(
        value: T,
        captured_at_ns: u64,
        ttl_ns: u64,
        now_ns: u64,
    ) -> Result<Self, AnchorError> {
        let expires_at_ns = captured_at_ns
            .checked_add(ttl_ns)
            .ok_or(AnchorError::Overflow)?;
        if expires_at_ns <= now_ns {
            return Err(AnchorError::ExpiredOnArrival);
        }
        Ok(Self {
            value,
            captured_at_ns,
            expires_at_ns,
        })
    }
    /// Reader-side access. Stale or clock-regressed reads never return the value.
    pub fn get(&self, now_ns: u64) -> Result<T, AnchorError> {
        if now_ns < self.captured_at_ns {
            return Err(AnchorError::ClockRegression);
        }
        if now_ns >= self.expires_at_ns {
            return Err(AnchorError::Expired);
        }
        Ok(self.value)
    }
    pub fn captured_at_ns(&self) -> u64 {
        self.captured_at_ns
    }
    pub fn expires_at_ns(&self) -> u64 {
        self.expires_at_ns
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiry_is_anchored_to_capture_not_receipt() {
        // Captured at 100, TTL 50, received at 140: expires at 150, not 190.
        let a = Anchored::new(7u8, 100, 50, 140).unwrap();
        assert_eq!(a.expires_at_ns(), 150);
        assert_eq!(a.get(149), Ok(7));
        assert_eq!(a.get(150), Err(AnchorError::Expired));
    }
    #[test]
    fn fail_closed_paths() {
        assert_eq!(
            Anchored::new(1u8, 100, 50, 150),
            Err(AnchorError::ExpiredOnArrival)
        );
        assert_eq!(
            Anchored::new(1u8, u64::MAX, 1, 0),
            Err(AnchorError::Overflow)
        );
        let a = Anchored::new(1u8, 100, 50, 100).unwrap();
        assert_eq!(a.get(99), Err(AnchorError::ClockRegression));
    }
}
