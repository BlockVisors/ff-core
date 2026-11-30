//! Deterministic network simulation (FoundationDB-style): seeded delays, drops and partitions,
//! sim-time timers. Same seed => same run, so any failure replays exactly.

use crate::msg::Msg;
use crate::replica::{Replica, To};
use std::collections::{BTreeMap, BTreeSet};

pub struct Sim {
    pub replicas: Vec<Replica>,
    queue: BTreeMap<(u64, u64), (u32, u32, Msg)>,
    seq: u64,
    pub now: u64,
    rng: u64,
    pub delay_min_ns: u64,
    pub delay_jitter_ns: u64,
    pub drop_per_million: u64,
    pub partitioned: BTreeSet<u32>,
    pub delivered: u64,
    pub dropped: u64,
}

impl Sim {
    pub fn new(replicas: Vec<Replica>, seed: u64) -> Self {
        Self {
            replicas,
            queue: BTreeMap::new(),
            seq: 0,
            now: 1,
            rng: seed | 1,
            delay_min_ns: 20_000,
            delay_jitter_ns: 80_000,
            drop_per_million: 0,
            partitioned: BTreeSet::new(),
            delivered: 0,
            dropped: 0,
        }
    }

    fn rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    fn send(&mut self, from: u32, to: u32, msg: Msg) {
        if self.partitioned.contains(&from)
            || self.partitioned.contains(&to)
            || (self.drop_per_million > 0 && self.rand() % 1_000_000 < self.drop_per_million)
        {
            self.dropped += 1;
            return;
        }
        let d = self.delay_min_ns + self.rand() % self.delay_jitter_ns.max(1);
        self.seq += 1;
        self.queue.insert((self.now + d, self.seq), (to, from, msg));
    }

    fn route(&mut self, from: u32, out: Vec<(To, Msg)>) {
        let n = self.replicas.len() as u32;
        for (to, m) in out {
            match to {
                To::All => {
                    for p in 0..n {
                        if p != from {
                            self.send(from, p, m.clone());
                        }
                    }
                }
                To::One(p) => {
                    if p != from {
                        self.send(from, p, m)
                    }
                }
            }
        }
    }

    /// Advance sim time to `until`, ticking every replica every `tick_ns`.
    pub fn run_until(&mut self, until: u64, tick_ns: u64) {
        while self.now < until {
            let next_tick = self.now + tick_ns;
            while let Some((&(t, s), _)) = self.queue.iter().next() {
                if t > next_tick {
                    break;
                }
                let (to, from, msg) = self.queue.remove(&(t, s)).expect("present");
                self.now = self.now.max(t);
                if self.partitioned.contains(&to) {
                    self.dropped += 1;
                    continue;
                }
                let mut out = Vec::new();
                self.replicas[to as usize].handle(self.now, from, msg, &mut out);
                self.delivered += 1;
                self.route(to, out);
            }
            self.now = next_tick;
            for i in 0..self.replicas.len() {
                if self.partitioned.contains(&(i as u32)) {
                    continue;
                }
                let mut out = Vec::new();
                self.replicas[i].tick(self.now, &mut out);
                self.route(i as u32, out);
            }
        }
    }
}
