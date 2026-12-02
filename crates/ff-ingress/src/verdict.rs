//! Lock-free verdict table (Arch §6.1 item 3, §7.2). One writer, many readers.

use core::sync::atomic::{fence, AtomicU64, Ordering::*};

pub const GLOBAL_KEY: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hysteresis {
    Clear = 0,
    Watch = 1,
    Confirmed = 2,
    Releasing = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictWrite {
    pub model_version: u32,
    pub key: u64,
    pub snapshot_time_ns: u64,
    pub ttl_ns: u64,
    pub score_q16: u16,
    pub conf_q16: u16,
    pub overlay: u16,
    pub label: u8,
    pub key_class: u8,
    pub hysteresis: Hysteresis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictView {
    pub model_version: u32,
    pub key: u64,
    pub snapshot_time_ns: u64,
    pub expires_at_ns: u64,
    pub score_q16: u16,
    pub conf_q16: u16,
    pub label: u8,
    pub hysteresis: Hysteresis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    Fresh(VerdictView),
    Expired,
    Missing,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WriteError {
    ExpiredOnArrival,
    TableFull,
}

#[repr(C, align(64))]
struct Line {
    w: [AtomicU64; 8],
}
const _: () = assert!(core::mem::size_of::<Line>() == 64);
// w0 = seq | model_version << 32; w1 = key; w2 = snapshot_time; w3 = expires_at;
// w4 = score | conf << 16 | overlay << 32 | label << 48 | flags << 56; w5..7 reserved.

pub struct VerdictTable {
    t: Box<[Line]>,
    mask: usize,
    max_probe: usize,
    max_retries: u32,
    stats: VerdictStats,
}

/// Hot-path counters (Arch §6.14), each on its own cache line. `stale` counts lookups that found
/// the key past its capture-anchored expiry; `torn` counts lookups that gave up on a line still
/// under write after the bounded retries. Both fail closed (treated as expired).
#[derive(Default)]
pub struct VerdictStats {
    pub reads: ff_telemetry::Counter,
    pub fresh: ff_telemetry::Counter,
    pub stale: ff_telemetry::Counter,
    pub torn: ff_telemetry::Counter,
    pub missing: ff_telemetry::Counter,
    pub writes: ff_telemetry::Counter,
    pub write_rejected: ff_telemetry::Counter,
}

fn mix(k: u64) -> u64 {
    let mut z = k ^ 0x6A09_E667_F3BC_C909;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl VerdictTable {
    pub fn new(capacity: usize, max_probe: usize, max_retries: u32) -> Self {
        assert!(capacity.is_power_of_two());
        let t: Vec<Line> = (0..capacity)
            .map(|_| Line {
                w: core::array::from_fn(|_| AtomicU64::new(0)),
            })
            .collect();
        Self {
            t: t.into(),
            mask: capacity - 1,
            max_probe,
            max_retries,
            stats: VerdictStats::default(),
        }
    }

    pub fn stats(&self) -> &VerdictStats {
        &self.stats
    }

    /// Single writer only. Capture-anchored expiry; rejects entries already expired on arrival.
    pub fn write(&self, v: &VerdictWrite, now_ns: u64) -> Result<(), WriteError> {
        let r = self.write_inner(v, now_ns);
        match r {
            Ok(()) => self.stats.writes.inc(),
            Err(_) => self.stats.write_rejected.inc(),
        }
        r
    }

    fn write_inner(&self, v: &VerdictWrite, now_ns: u64) -> Result<(), WriteError> {
        let expires = v.snapshot_time_ns.saturating_add(v.ttl_ns);
        if expires <= now_ns {
            return Err(WriteError::ExpiredOnArrival);
        }
        let start = mix(v.key) as usize & self.mask;
        let mut slot = None;
        let mut oldest = (u64::MAX, 0usize);
        for i in 0..self.max_probe {
            let j = (start + i) & self.mask;
            let k = self.t[j].w[1].load(Relaxed);
            if k == v.key || k == 0 {
                slot = Some(j);
                break;
            }
            let e = self.t[j].w[3].load(Relaxed);
            if e <= now_ns {
                slot = Some(j);
                break;
            } // reuse an expired line
            if e < oldest.0 {
                oldest = (e, j);
            }
        }
        let j = slot.ok_or(WriteError::TableFull)?;
        let w = &self.t[j].w;
        let seq = (w[0].load(Relaxed) as u32).wrapping_add(1) | 1; // odd: write in progress
        w[0].store(seq as u64 | (v.model_version as u64) << 32, Relaxed);
        fence(Release);
        let flags = (v.key_class & 0b11) | ((v.hysteresis as u8) << 2);
        w[1].store(v.key, Relaxed);
        w[2].store(v.snapshot_time_ns, Relaxed);
        w[3].store(expires, Relaxed);
        w[4].store(
            v.score_q16 as u64
                | (v.conf_q16 as u64) << 16
                | (v.overlay as u64) << 32
                | (v.label as u64) << 48
                | (flags as u64) << 56,
            Relaxed,
        );
        w[0].store(
            seq.wrapping_add(1) as u64 | (v.model_version as u64) << 32,
            Release,
        ); // even: stable
        Ok(())
    }

    /// Lock-free read: bounded probe, bounded seqlock retries, torn => Expired (fail closed).
    pub fn lookup(&self, key: u64, now_ns: u64) -> Lookup {
        self.stats.reads.inc();
        let r = self.lookup_inner(key, now_ns);
        match r.0 {
            Lookup::Fresh(_) => self.stats.fresh.inc(),
            Lookup::Missing => self.stats.missing.inc(),
            Lookup::Expired if r.1 => self.stats.torn.inc(),
            Lookup::Expired => self.stats.stale.inc(),
        }
        r.0
    }

    /// (result, torn)
    fn lookup_inner(&self, key: u64, now_ns: u64) -> (Lookup, bool) {
        let start = mix(key) as usize & self.mask;
        for i in 0..self.max_probe {
            let w = &self.t[(start + i) & self.mask].w;
            for _ in 0..=self.max_retries {
                let s1 = w[0].load(Acquire);
                if s1 & 1 == 1 {
                    continue;
                }
                let k = w[1].load(Relaxed);
                let snap = w[2].load(Relaxed);
                let exp = w[3].load(Relaxed);
                let w4 = w[4].load(Relaxed);
                fence(Acquire);
                if w[0].load(Relaxed) != s1 {
                    continue;
                }
                if k == 0 {
                    return (Lookup::Missing, false);
                }
                if k != key {
                    break;
                } // stable read of another key: next probe
                if now_ns >= exp || now_ns < snap {
                    return (Lookup::Expired, false);
                }
                let flags = (w4 >> 56) as u8;
                let h = match (flags >> 2) & 0b11 {
                    0 => Hysteresis::Clear,
                    1 => Hysteresis::Watch,
                    2 => Hysteresis::Confirmed,
                    _ => Hysteresis::Releasing,
                };
                return (
                    Lookup::Fresh(VerdictView {
                        model_version: (s1 >> 32) as u32,
                        key: k,
                        snapshot_time_ns: snap,
                        expires_at_ns: exp,
                        score_q16: w4 as u16,
                        conf_q16: (w4 >> 16) as u16,
                        label: (w4 >> 48) as u8,
                        hysteresis: h,
                    }),
                    false,
                );
            }
            // Retries exhausted on a line under write: torn, treated as expired.
            if w[0].load(Relaxed) & 1 == 1 || w[1].load(Relaxed) == key {
                return (Lookup::Expired, true);
            }
        }
        (Lookup::Missing, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn vw(key: u64, snap: u64, ttl: u64, h: Hysteresis, tag: u16) -> VerdictWrite {
        VerdictWrite {
            model_version: tag as u32,
            key,
            snapshot_time_ns: snap,
            ttl_ns: ttl,
            score_q16: tag,
            conf_q16: tag,
            overlay: 0,
            label: tag as u8,
            key_class: 1,
            hysteresis: h,
        }
    }

    #[test]
    fn capture_anchored_expiry() {
        let t = VerdictTable::new(64, 8, 4);
        assert_eq!(
            t.write(&vw(5, 100, 50, Hysteresis::Watch, 1), 160),
            Err(WriteError::ExpiredOnArrival)
        );
        t.write(&vw(5, 100, 50, Hysteresis::Watch, 1), 120).unwrap();
        assert!(
            matches!(t.lookup(5, 149), Lookup::Fresh(v) if v.expires_at_ns == 150 && v.hysteresis == Hysteresis::Watch)
        );
        assert_eq!(t.lookup(5, 150), Lookup::Expired);
        assert_eq!(t.lookup(6, 120), Lookup::Missing);
    }

    /// Concurrent writer and readers: every successful read is one whole write (all fields carry
    /// the same tag), never a mix. Torn reads surface only as Expired.
    #[test]
    fn hot_path_counters_classify_every_lookup() {
        let t = VerdictTable::new(64, 8, 4);
        t.write(&vw(5, 1_000, 500, Hysteresis::Clear, 1), 1_100)
            .unwrap();
        assert!(t
            .write(&vw(6, 1_000, 50, Hysteresis::Clear, 1), 1_100)
            .is_err());
        assert!(matches!(t.lookup(5, 1_200), Lookup::Fresh(_)));
        assert_eq!(t.lookup(5, 1_600), Lookup::Expired);
        assert_eq!(t.lookup(9, 1_200), Lookup::Missing);
        let s = t.stats();
        assert_eq!(
            [
                s.reads.get(),
                s.fresh.get(),
                s.stale.get(),
                s.torn.get(),
                s.missing.get()
            ],
            [3, 1, 1, 0, 1]
        );
        assert_eq!([s.writes.get(), s.write_rejected.get()], [1, 1]);
    }

    #[test]
    fn no_mixed_reads_under_concurrent_writes() {
        let t = Arc::new(VerdictTable::new(16, 4, 2));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tw = t.clone();
        let sw = stop.clone();
        let writer = std::thread::spawn(move || {
            let mut tag = 1u16;
            while !sw.load(Relaxed) {
                for k in 1..=8u64 {
                    tw.write(&vw(k, 1_000, 1_000_000, Hysteresis::Confirmed, tag), 1_000)
                        .unwrap();
                }
                tag = tag.wrapping_add(1).max(1);
                std::thread::yield_now();
            }
        });
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let tr = t.clone();
                std::thread::spawn(move || {
                    let (mut fresh, mut expired) = (0u64, 0u64);
                    for i in 0..300_000u64 {
                        match tr.lookup(1 + i % 8, 2_000) {
                            Lookup::Fresh(v) => {
                                assert_eq!(v.score_q16, v.conf_q16);
                                assert_eq!(v.score_q16 as u32, v.model_version);
                                assert_eq!(v.label, v.score_q16 as u8);
                                fresh += 1;
                            }
                            Lookup::Expired => expired += 1,
                            Lookup::Missing => {}
                        }
                    }
                    (fresh, expired)
                })
            })
            .collect();
        let res: Vec<(u64, u64)> = readers.into_iter().map(|h| h.join().unwrap()).collect();
        stop.store(true, Relaxed);
        writer.join().unwrap();
        // The property under test is the assert inside the loop (no mixed entry is ever returned).
        assert!(res.iter().map(|r| r.0).sum::<u64>() > 0);
        // Every lookup is classified exactly once, concurrently.
        let st = t.stats();
        assert_eq!(
            st.reads.get(),
            st.fresh.get() + st.stale.get() + st.torn.get() + st.missing.get()
        );
        let expired: u64 = res.iter().map(|r| r.1).sum();
        assert_eq!(st.stale.get() + st.torn.get(), expired);
    }
}
