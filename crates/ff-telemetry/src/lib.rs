//! Hot-path telemetry (Arch §6.14).
//!
//! * [`Counter`]: one `AtomicU64` on its own cache line. Writers use `Relaxed` adds; the hot
//!   path never takes a lock or allocates.
//! * [`Histogram`]: fixed log-linear buckets (8 sub-buckets per power of two, so a reported
//!   quantile is the upper edge of its bucket, at most 12.5% above the true value), plus an exact
//!   count, sum and max. Integer arithmetic only.
//! * [`export`]: reads everything into a [`export::Snapshot`] and renders the Prometheus text
//!   format. Metric names come from code, never from configuration, and must not name a `[TS]`
//!   value (the guardrail and the API's redaction both check).

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[repr(align(64))]
#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    #[inline]
    pub fn inc(&self) {
        self.0.fetch_add(1, Relaxed);
    }
    #[inline]
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

const SUB_BITS: u32 = 3;
const SUB: usize = 1 << SUB_BITS;
/// Buckets cover every u64: values below 8 exactly, then 8 per power of two.
pub const BUCKETS: usize = (64 - SUB_BITS as usize + 1) * SUB;

#[inline]
fn bucket(v: u64) -> usize {
    if v < SUB as u64 {
        return v as usize;
    }
    let e = 63 - v.leading_zeros(); // >= SUB_BITS
    let m = (v >> (e - SUB_BITS)) as usize & (SUB - 1);
    (e - SUB_BITS + 1) as usize * SUB + m
}

/// Smallest value that falls in bucket `i`.
fn lower(i: usize) -> u64 {
    if i < SUB {
        return i as u64;
    }
    let e = (i / SUB) as u32 + SUB_BITS - 1;
    ((SUB + i % SUB) as u64) << (e - SUB_BITS)
}

/// Largest value that falls in bucket `i`.
fn upper(i: usize) -> u64 {
    if i + 1 >= BUCKETS {
        u64::MAX
    } else {
        lower(i + 1) - 1
    }
}

pub struct Histogram {
    buckets: Box<[AtomicU64]>,
    count: Counter,
    sum: Counter,
    max: Counter,
}

impl Default for Histogram {
    fn default() -> Self {
        Self::new()
    }
}

impl Histogram {
    pub fn new() -> Self {
        Self {
            buckets: (0..BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            count: Counter::new(),
            sum: Counter::new(),
            max: Counter::new(),
        }
    }

    #[inline]
    pub fn record(&self, v: u64) {
        self.buckets[bucket(v)].fetch_add(1, Relaxed);
        self.count.inc();
        self.sum.add(v);
        self.max.0.fetch_max(v, Relaxed);
    }

    pub fn count(&self) -> u64 {
        self.count.get()
    }

    /// Upper bucket edge holding the `permille`-th value (500 = p50, 990 = p99), capped at the
    /// exact max. `None` when empty.
    pub fn quantile(&self, permille: u64) -> Option<u64> {
        let counts: Vec<u64> = self.buckets.iter().map(|b| b.load(Relaxed)).collect();
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let rank = (total * permille.min(1000)).div_ceil(1000).max(1);
        let mut seen = 0;
        for (i, c) in counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                return Some(upper(i).min(self.max.get()));
            }
        }
        Some(self.max.get())
    }

    pub fn summary(&self) -> HistSummary {
        HistSummary {
            count: self.count.get(),
            sum: self.sum.get(),
            p50: self.quantile(500).unwrap_or(0),
            p99: self.quantile(990).unwrap_or(0),
            max: self.max.get(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistSummary {
    pub count: u64,
    pub sum: u64,
    pub p50: u64,
    pub p99: u64,
    pub max: u64,
}

pub mod export {
    use super::{Counter, HistSummary, Histogram};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Value {
        Counter(u64),
        Gauge(u64),
        Histogram(HistSummary),
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Metric {
        pub name: &'static str,
        pub help: &'static str,
        pub value: Value,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Snapshot(pub Vec<Metric>);

    impl Snapshot {
        pub fn counter(&mut self, name: &'static str, help: &'static str, c: &Counter) {
            self.0.push(Metric {
                name,
                help,
                value: Value::Counter(c.get()),
            });
        }
        pub fn gauge(&mut self, name: &'static str, help: &'static str, v: u64) {
            self.0.push(Metric {
                name,
                help,
                value: Value::Gauge(v),
            });
        }
        pub fn histogram(&mut self, name: &'static str, help: &'static str, h: &Histogram) {
            self.0.push(Metric {
                name,
                help,
                value: Value::Histogram(h.summary()),
            });
        }
        pub fn get(&self, name: &str) -> Option<&Value> {
            self.0.iter().find(|m| m.name == name).map(|m| &m.value)
        }

        /// Prometheus text exposition (version 0.0.4). Histograms are exported as summaries
        /// with the p50/p99 bucket edges.
        pub fn prometheus(&self) -> String {
            let mut out = String::new();
            for m in &self.0 {
                let (kind, lines) = match &m.value {
                    Value::Counter(v) => ("counter", format!("{} {v}\n", m.name)),
                    Value::Gauge(v) => ("gauge", format!("{} {v}\n", m.name)),
                    Value::Histogram(h) => (
                        "summary",
                        format!(
                            "{n}{{quantile=\"0.5\"}} {}\n{n}{{quantile=\"0.99\"}} {}\n{n}_sum {}\n{n}_count {}\n",
                            h.p50,
                            h.p99,
                            h.sum,
                            h.count,
                            n = m.name
                        ),
                    ),
                };
                out.push_str(&format!(
                    "# HELP {} {}\n# TYPE {} {kind}\n{lines}",
                    m.name, m.help, m.name
                ));
            }
            out
        }
    }

    /// Valid Prometheus metric name, and in the `ff_` namespace.
    pub fn valid_name(n: &str) -> bool {
        n.starts_with("ff_")
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_cover_u64_monotonically() {
        assert_eq!(bucket(0), 0);
        assert_eq!(bucket(7), 7);
        assert_eq!(bucket(8), 8);
        assert_eq!(bucket(15), 15);
        assert_eq!(bucket(16), 16);
        assert_eq!(bucket(u64::MAX), BUCKETS - 1);
        for i in 0..BUCKETS - 1 {
            assert!(lower(i) <= upper(i));
            assert_eq!(upper(i) + 1, lower(i + 1));
            assert_eq!(bucket(lower(i)), i);
            assert_eq!(bucket(upper(i)), i);
        }
        // Relative bucket width stays within 1/8 above 8.
        for i in SUB..BUCKETS - 1 {
            assert!((upper(i) - lower(i) + 1) * 8 <= lower(i));
        }
    }

    #[test]
    fn quantiles_are_bucket_edges_within_an_eighth() {
        let h = Histogram::new();
        assert_eq!(h.quantile(500), None);
        for v in 1..=10_000u64 {
            h.record(v);
        }
        let p50 = h.quantile(500).unwrap();
        let p99 = h.quantile(990).unwrap();
        assert!((5_000..=5_000 + 5_000 / 8).contains(&p50), "{p50}");
        assert!((9_900..=10_000).contains(&p99), "{p99}");
        assert_eq!(h.quantile(1000), Some(10_000));
        let s = h.summary();
        assert_eq!((s.count, s.sum, s.max), (10_000, 50_005_000, 10_000));
    }

    #[test]
    fn concurrent_counts_are_exact() {
        let h = std::sync::Arc::new(Histogram::new());
        let c = std::sync::Arc::new(Counter::new());
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let (h, c) = (h.clone(), c.clone());
                std::thread::spawn(move || {
                    for v in 0..50_000u64 {
                        h.record(v * (t + 1));
                        c.inc();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!((h.count(), c.get()), (200_000, 200_000));
    }

    #[test]
    fn prometheus_text() {
        let mut s = export::Snapshot::default();
        let c = Counter::new();
        c.add(3);
        s.counter("ff_verdict_reads_total", "Verdict table lookups.", &c);
        s.gauge("ff_mempool_requests", "Requests waiting.", 7);
        let h = Histogram::new();
        h.record(100);
        s.histogram("ff_commit_latency_ns", "Commit latency.", &h);
        let t = s.prometheus();
        assert!(t.contains("# TYPE ff_verdict_reads_total counter\nff_verdict_reads_total 3\n"));
        assert!(t.contains("ff_mempool_requests 7\n"));
        assert!(t.contains("ff_commit_latency_ns{quantile=\"0.99\"} 100\n"));
        assert!(t.contains("ff_commit_latency_ns_count 1\n"));
        assert!(s.0.iter().all(|m| export::valid_name(m.name)));
        assert!(!export::valid_name("ff_Bad-name"));
    }
}
