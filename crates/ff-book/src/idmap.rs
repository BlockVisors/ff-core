//! Fixed-capacity open-addressed map (trader_handle, client_ref) -> slab index, linear probing,
//! tombstones. Deterministic: lookups only, never iterated.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Entry {
    pub state: u8,
    pub trader: u32,
    pub client_ref: u64,
    pub idx: u32,
}
pub const EMPTY: u8 = 0;
pub const FULL: u8 = 1;
pub const TOMB: u8 = 2;

#[derive(Clone)]
pub struct IdMap {
    pub t: Vec<Entry>,
    mask: usize,
}

fn h(trader: u32, client_ref: u64) -> u64 {
    // SplitMix64 finalizer: fixed, public, deterministic.
    let mut z = (trader as u64) << 32 ^ client_ref ^ 0x9E37_79B9_7F4A_7C15;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl IdMap {
    pub fn new(cap: usize) -> Self {
        let c = cap.next_power_of_two() * 2;
        Self {
            t: vec![Entry::default(); c],
            mask: c - 1,
        }
    }

    /// Rebuilds a map from its table (a book image). `None` unless the table length is a power
    /// of two, at least 2, and every entry's state is known.
    pub fn from_table(t: Vec<Entry>) -> Option<Self> {
        if t.len() < 2 || !t.len().is_power_of_two() || t.iter().any(|e| e.state > TOMB) {
            return None;
        }
        let mask = t.len() - 1;
        Some(Self { t, mask })
    }

    pub fn find(&self, trader: u32, client_ref: u64) -> Option<(usize, u32)> {
        let mut i = h(trader, client_ref) as usize & self.mask;
        for _ in 0..=self.mask {
            let e = self.t[i];
            if e.state == EMPTY {
                return None;
            }
            if e.state == FULL && e.trader == trader && e.client_ref == client_ref {
                return Some((i, e.idx));
            }
            i = (i + 1) & self.mask;
        }
        None
    }

    /// Slot to insert into (first tombstone or empty on the probe path).
    pub fn insert_slot(&self, trader: u32, client_ref: u64) -> Option<usize> {
        let mut i = h(trader, client_ref) as usize & self.mask;
        for _ in 0..=self.mask {
            if self.t[i].state != FULL {
                return Some(i);
            }
            i = (i + 1) & self.mask;
        }
        None
    }
}
