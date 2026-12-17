//! Deterministic network simulation (FoundationDB-style): seeded delays, drops and partitions,
//! sim-time timers. Same seed => same run, so any failure replays exactly.

use crate::msg::Msg;
use crate::replica::{Checkpoint, Replica, To};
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
    /// Links that drop every message, as (from, to): for splits and single cut links.
    pub blocked: BTreeSet<(u32, u32)>,
    /// Extra delay on a link, as (from, to) -> ns: for slow nodes. Added to every message on it.
    pub slow: BTreeMap<(u32, u32), u64>,
    pub delivered: u64,
    pub dropped: u64,
    /// Bulk state transfers (checkpoint shipping) in flight: (due, target, checkpoint).
    transfers: Vec<(u64, u32, Checkpoint)>,
    pub checkpoint_transfer_ns: u64,
    pub checkpoint_transfers: u64,
    /// When set, every message sent is also copied here (codec tests use it as a corpus).
    pub recorded: Option<Vec<Msg>>,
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
            blocked: BTreeSet::new(),
            slow: BTreeMap::new(),
            delivered: 0,
            dropped: 0,
            transfers: Vec::new(),
            checkpoint_transfer_ns: 2_000_000,
            checkpoint_transfers: 0,
            recorded: None,
        }
    }

    fn rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    fn send(&mut self, from: u32, to: u32, msg: Msg) {
        if let Some(r) = self.recorded.as_mut() {
            r.push(msg.clone());
        }
        if self.partitioned.contains(&from)
            || self.partitioned.contains(&to)
            || self.blocked.contains(&(from, to))
            || (self.drop_per_million > 0 && self.rand() % 1_000_000 < self.drop_per_million)
        {
            self.dropped += 1;
            return;
        }
        let d = self.delay_min_ns
            + self.rand() % self.delay_jitter_ns.max(1)
            + self.slow.get(&(from, to)).copied().unwrap_or(0);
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

    /// Queue the checkpoints a replica decided to ship (a lagging peer asked for batches it no
    /// longer holds, or is far behind). One transfer per target and checkpoint at a time.
    fn ship_checkpoints(&mut self, from: u32) {
        let asks = std::mem::take(&mut self.replicas[from as usize].pending_ckpt_for);
        for (to, seq) in asks {
            let Some(c) = self.replicas[from as usize].stable_checkpoint.as_ref() else {
                continue;
            };
            if c.batch_seq != seq
                || self.partitioned.contains(&from)
                || self.partitioned.contains(&to)
                || self
                    .transfers
                    .iter()
                    .any(|(_, t, x)| *t == to && x.batch_seq >= seq)
            {
                continue;
            }
            let due = self.now + self.checkpoint_transfer_ns;
            self.transfers.push((due, to, c.clone()));
        }
    }

    fn deliver_checkpoints(&mut self) {
        let now = self.now;
        let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.transfers)
            .into_iter()
            .partition(|(t, _, _)| *t <= now);
        self.transfers = rest;
        for (_, to, c) in due {
            if self.partitioned.contains(&to) {
                self.dropped += 1;
                continue;
            }
            if self.replicas[to as usize].install_checkpoint(&c) {
                self.checkpoint_transfers += 1;
            }
        }
    }

    /// Share signature-check results among the simulated replicas (all built with the same
    /// peer keys) and return the memo, so the harness can prefill it and use it too.
    pub fn share_verification(&mut self) -> std::sync::Arc<crate::memo::VerifyMemo> {
        let m = std::sync::Arc::new(crate::memo::VerifyMemo::default());
        for r in &mut self.replicas {
            r.set_verify_memo(m.clone());
        }
        m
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
                self.ship_checkpoints(to);
            }
            self.now = next_tick;
            self.deliver_checkpoints();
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
