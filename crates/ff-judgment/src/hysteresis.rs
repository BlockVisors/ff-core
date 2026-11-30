//! Per-key hysteresis (Arch §6.1 warm path):
//! CLEAR →(1 qualifying)→ WATCH →(N consecutive qualifying)→ CONFIRMED →(1 non-qualifying)→
//! RELEASING →(M consecutive non-qualifying)→ CLEAR. WATCH falls back to CLEAR on a
//! non-qualifying update; RELEASING returns to CONFIRMED on a qualifying one.
//! N ∈ [2, 5] and M ∈ [2, 10] as tuned are `[TS]`.

use ff_ingress::Hysteresis;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
pub struct HystParams {
    pub n: u32,
    pub m: u32,
}

impl HystParams {
    pub fn valid(&self) -> bool {
        (2..=5).contains(&self.n) && (2..=10).contains(&self.m)
    }
}

#[derive(Default)]
pub struct HysteresisEngine {
    states: BTreeMap<u64, (Hysteresis, u32)>,
}

impl HysteresisEngine {
    pub fn update(&mut self, key: u64, qualifying: bool, p: HystParams) -> Hysteresis {
        let (st, c) = self
            .states
            .get(&key)
            .copied()
            .unwrap_or((Hysteresis::Clear, 0));
        use Hysteresis::*;
        let next = match (st, qualifying) {
            (Clear, true) => (Watch, 1),
            (Clear, false) => (Clear, 0),
            (Watch, true) => {
                if c + 1 >= p.n {
                    (Confirmed, 0)
                } else {
                    (Watch, c + 1)
                }
            }
            (Watch, false) => (Clear, 0),
            (Confirmed, true) => (Confirmed, 0),
            (Confirmed, false) => (Releasing, 1),
            (Releasing, true) => (Confirmed, 0),
            (Releasing, false) => {
                if c + 1 >= p.m {
                    (Clear, 0)
                } else {
                    (Releasing, c + 1)
                }
            }
        };
        if next.0 == Clear {
            self.states.remove(&key);
        } else {
            self.states.insert(key, next);
        }
        next.0
    }
    pub fn state(&self, key: u64) -> Hysteresis {
        self.states.get(&key).map_or(Hysteresis::Clear, |x| x.0)
    }
    pub fn tracked(&self) -> usize {
        self.states.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Hysteresis::*;
    #[test]
    fn transitions() {
        let p = HystParams { n: 3, m: 2 };
        let mut h = HysteresisEngine::default();
        let seq = [true, true, true, false, true, false, false, true, false];
        let got: Vec<_> = seq.iter().map(|&q| h.update(7, q, p)).collect();
        assert_eq!(
            got,
            vec![Watch, Watch, Confirmed, Releasing, Confirmed, Releasing, Clear, Watch, Clear]
        );
        assert_eq!(h.tracked(), 0);
    }
}
