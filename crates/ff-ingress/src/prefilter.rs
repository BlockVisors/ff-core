//! Constant-time rolling-counter pre-filter. Feature set and weights are `[TS]`; Phase 1 uses one
//! public feature (per-key request rate over the window) to exercise the structure.

pub struct PreFilterParams {
    /// Bucket width and count: the rolling window is `bucket_ns × buckets`.
    pub bucket_ns: u64,
    pub buckets: usize,
    /// [TS] Q16 score per request in the window.
    pub weight_q16: u32,
    pub max_probe: usize,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    key: u64,
    epoch: u64,
    counts: [u32; 16],
}

pub struct PreFilter {
    t: Vec<Slot>,
    mask: usize,
    p: PreFilterParams,
    pub evictions: u64,
}

fn mix(k: u64) -> u64 {
    let mut z = k ^ 0x9E37_79B9_7F4A_7C15;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl PreFilter {
    pub fn new(capacity: usize, p: PreFilterParams) -> Self {
        assert!(capacity.is_power_of_two() && p.buckets > 0 && p.buckets <= 16 && p.max_probe > 0);
        Self {
            t: vec![Slot::default(); capacity],
            mask: capacity - 1,
            p,
            evictions: 0,
        }
    }

    /// Records one request for `key` at `now_ns` and returns `s_pre` (Q16, saturating).
    /// Bounded work: at most `max_probe` slots and `buckets` counters.
    pub fn observe(&mut self, key: u64, now_ns: u64) -> u32 {
        let epoch = now_ns / self.p.bucket_ns;
        let start = mix(key) as usize & self.mask;
        let mut victim = start;
        let mut oldest = u64::MAX;
        let mut found = None;
        for i in 0..self.p.max_probe {
            let j = (start + i) & self.mask;
            let s = &self.t[j];
            if s.key == key {
                found = Some(j);
                break;
            }
            if s.key == 0 {
                found = Some(j);
                break;
            }
            if s.epoch < oldest {
                oldest = s.epoch;
                victim = j;
            }
        }
        let j = match found {
            Some(j) => j,
            None => {
                self.evictions += 1;
                self.t[victim] = Slot::default();
                victim
            }
        };
        let nb = self.p.buckets as u64;
        let s = &mut self.t[j];
        if s.key != key {
            *s = Slot {
                key,
                epoch,
                counts: [0; 16],
            };
        }
        // Age out buckets that left the window since the last touch.
        let gap = epoch.saturating_sub(s.epoch).min(nb);
        for g in 1..=gap {
            s.counts[((s.epoch + g) % nb) as usize] = 0;
        }
        s.epoch = epoch;
        let b = (epoch % nb) as usize;
        s.counts[b] = s.counts[b].saturating_add(1);
        let total: u64 = s.counts[..self.p.buckets].iter().map(|&c| c as u64).sum();
        (total * self.p.weight_q16 as u64).min(u32::MAX as u64) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // ff:synthetic-begin
    fn p() -> PreFilterParams {
        PreFilterParams {
            bucket_ns: 1_000,
            buckets: 4,
            weight_q16: 1_000,
            max_probe: 8,
        }
    }
    // ff:synthetic-end
    #[test]
    fn window_rolls() {
        let mut f = PreFilter::new(64, p());
        for t in 0..10 {
            f.observe(42, t * 100);
        }
        assert_eq!(f.observe(42, 999), 11_000);
        // 5 buckets later everything has aged out.
        assert_eq!(f.observe(42, 6_000), 1_000);
        assert_eq!(f.observe(7, 6_000), 1_000);
    }
    #[test]
    fn bounded_under_key_flood() {
        let mut f = PreFilter::new(64, p());
        for k in 1..10_000u64 {
            f.observe(k, k);
        }
        assert!(f.evictions > 0);
    }
}
