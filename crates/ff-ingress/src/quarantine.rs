//! Per-thread quarantine ring with a dwell deadline per entry and a configurable overflow policy.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    DropOldest,
    RejectNew,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held<T: Copy> {
    pub item: T,
    pub dwell_deadline_ns: u64,
}

pub struct QuarantineRing<T: Copy> {
    buf: Vec<Option<Held<T>>>,
    head: usize,
    len: usize,
    policy: Overflow,
    pub dropped_oldest: u64,
    pub rejected_new: u64,
}

impl<T: Copy> QuarantineRing<T> {
    pub fn new(capacity: usize, policy: Overflow) -> Self {
        Self {
            buf: vec![None; capacity],
            head: 0,
            len: 0,
            policy,
            dropped_oldest: 0,
            rejected_new: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns false if the item was rejected by the overflow policy.
    pub fn push(&mut self, item: T, now_ns: u64, d_max_ns: u64) -> bool {
        let cap = self.buf.len();
        if self.len == cap {
            match self.policy {
                Overflow::RejectNew => {
                    self.rejected_new += 1;
                    return false;
                }
                Overflow::DropOldest => {
                    self.buf[self.head] = None;
                    self.head = (self.head + 1) % cap;
                    self.len -= 1;
                    self.dropped_oldest += 1;
                }
            }
        }
        self.buf[(self.head + self.len) % cap] = Some(Held {
            item,
            dwell_deadline_ns: now_ns.saturating_add(d_max_ns),
        });
        self.len += 1;
        true
    }

    /// Pops entries whose dwell deadline passed (for drop / re-inspect / shadow execution).
    pub fn pop_due(&mut self, now_ns: u64) -> Option<T> {
        let h = self.buf[self.head]?;
        if h.dwell_deadline_ns > now_ns {
            return None;
        }
        self.buf[self.head] = None;
        self.head = (self.head + 1) % self.buf.len();
        self.len -= 1;
        Some(h.item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overflow_policies_and_dwell() {
        let mut r = QuarantineRing::new(2, Overflow::DropOldest);
        r.push(1, 0, 10);
        r.push(2, 0, 10);
        r.push(3, 5, 10);
        assert_eq!(r.dropped_oldest, 1);
        assert_eq!(r.pop_due(9), None);
        assert_eq!(r.pop_due(10), Some(2));
        let mut q = QuarantineRing::new(1, Overflow::RejectNew);
        assert!(q.push(1, 0, 1));
        assert!(!q.push(2, 0, 1));
        assert_eq!(q.rejected_new, 1);
    }
}
