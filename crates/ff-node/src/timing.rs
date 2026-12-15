//! Where commit latency goes: running totals per stage, for the node status.
//!
//! Each stage keeps a count, a sum, a maximum and a histogram with four buckets per doubling
//! (25% resolution), so a reader can take two status snapshots and read the stage's mean and
//! percentiles over the time between them. Observation only: nothing the node decides reads it.

use serde::{Deserialize, Serialize};

/// Histogram buckets: four per doubling from 1 µs, up to about 18 minutes.
pub const BUCKETS: usize = 120;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Stage {
    pub n: u64,
    pub sum_ns: u64,
    pub max_ns: u64,
    /// Counts by [`bucket`]; empty until the first sample.
    pub buckets: Vec<u64>,
}

/// The histogram bucket of a duration.
pub fn bucket(ns: u64) -> usize {
    let us = ns / 1_000;
    if us < 4 {
        return us as usize;
    }
    let o = 63 - us.leading_zeros() as usize;
    let sub = ((us >> (o - 2)) & 3) as usize;
    (4 * (o - 1) + sub).min(BUCKETS - 1)
}

/// The upper end of a bucket, in ns.
pub fn bucket_upper_ns(i: usize) -> u64 {
    if i < 4 {
        return (i as u64 + 1) * 1_000;
    }
    let (o, sub) = (i / 4 + 1, (i % 4) as u64);
    ((5 + sub) << (o - 2)) * 1_000
}

impl Stage {
    pub fn record(&mut self, ns: u64) {
        self.n += 1;
        self.sum_ns = self.sum_ns.saturating_add(ns);
        self.max_ns = self.max_ns.max(ns);
        if self.buckets.is_empty() {
            self.buckets = vec![0; BUCKETS];
        }
        self.buckets[bucket(ns)] += 1;
    }

    /// The samples recorded after `earlier` (a snapshot of the same stage). The maximum is the
    /// upper end of the highest bucket that grew, unless the overall maximum grew.
    pub fn since(&self, earlier: &Stage) -> Stage {
        let buckets: Vec<u64> = (0..self.buckets.len())
            .map(|i| self.buckets[i] - earlier.buckets.get(i).copied().unwrap_or(0))
            .collect();
        let max_ns = if self.max_ns > earlier.max_ns {
            self.max_ns
        } else {
            buckets
                .iter()
                .rposition(|c| *c > 0)
                .map_or(0, bucket_upper_ns)
                .min(self.max_ns)
        };
        Stage {
            n: self.n - earlier.n,
            sum_ns: self.sum_ns - earlier.sum_ns,
            max_ns,
            buckets,
        }
    }

    pub fn mean_ns(&self) -> u64 {
        self.sum_ns.checked_div(self.n).unwrap_or(0)
    }

    /// The upper end of the bucket that holds the `p`th percentile (`p` in 1..=100), capped at
    /// the maximum.
    pub fn percentile_ns(&self, p: u64) -> u64 {
        let want = (self.n * p).div_ceil(100).max(1);
        let mut seen = 0;
        for (i, c) in self.buckets.iter().enumerate() {
            seen += c;
            if seen >= want {
                return bucket_upper_ns(i).min(self.max_ns);
            }
        }
        self.max_ns
    }
}

/// Commit latency by stage, as this node sees it. Times between nodes compare clocks, which
/// agree only when the nodes share a machine (as in the cluster tests).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimingStatus {
    /// A client request this node admitted, until the leader's clock stamps the batch that
    /// commits it (`batch_time_ns`): time spent waiting for a batch.
    pub queue_wait: Stage,
    /// A batch's `batch_time_ns` until this node has committed it and written it to disk:
    /// leader execution, the consensus rounds, follower execution and the disk write.
    pub propose_to_commit: Stage,
    /// Executing a batch body as the leader proposing it.
    pub execute_leader: Stage,
    /// Executing a batch body proposed by another replica (or replayed on a commit).
    pub execute_follower: Stage,
    /// Appending committed batches and checkpoint votes, then syncing, when anything was
    /// written.
    pub disk_write: Stage,
    /// Writing the view, votes and lock before a vote leaves.
    pub safety_write: Stage,
    /// The replica handling one peer message on the event loop, by kind: a proposal
    /// (verifying and executing it, then voting), a vote, a quorum certificate (prepare or
    /// commit), and everything else.
    pub handle_propose: Stage,
    pub handle_vote: Stage,
    pub handle_qc: Stage,
    pub handle_other: Stage,
    /// A peer message decoded by its link until the event loop takes it.
    pub recv_loop_wait: Stage,
    /// The peer links' own work.
    pub links: LinkTiming,
}

/// Time spent in this node's peer links, per frame (a message split for sending counts once
/// per frame on the sending side).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkTiming {
    /// Queued by the event loop until the link to that peer takes it.
    pub send_queue_wait: Stage,
    /// Messages dropped unsent: queued while the peer could not be reached, or stale.
    pub dropped: u64,
    /// Encoding and sealing a frame.
    pub send_encode: Stage,
    /// Writing a sealed frame to the socket.
    pub send_write: Stage,
    /// Opening and decoding a frame once all its bytes have arrived.
    pub recv_decode: Stage,
    /// Checking the signatures a message carries, before the event loop gets it.
    pub recv_verify: Stage,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_ordered_and_hold_their_samples() {
        let mut last = 0;
        for i in 0..BUCKETS {
            let up = bucket_upper_ns(i);
            assert!(up > last, "bucket {i}");
            last = up;
        }
        for ns in [
            0,
            999,
            1_000,
            3_999,
            4_000,
            7_999,
            8_000,
            12_345,
            9_999_999,
            1 << 40,
        ] {
            let b = bucket(ns);
            assert!(ns < bucket_upper_ns(b), "{ns}");
            if b > 0 && b < BUCKETS - 1 {
                assert!(ns >= bucket_upper_ns(b - 1), "{ns}");
            }
        }
    }

    #[test]
    fn a_window_between_snapshots_reads_its_own_samples() {
        let mut s = Stage::default();
        for _ in 0..100 {
            s.record(50_000_000);
        }
        let before = s.clone();
        for i in 1..=100u64 {
            s.record(i * 100_000);
        }
        let w = s.since(&before);
        assert_eq!(w.n, 100);
        assert_eq!(w.mean_ns(), 5_050_000);
        // 25% buckets: the median (5 ms) is reported as at most 25% high.
        let p50 = w.percentile_ns(50);
        assert!((5_000_000..=6_250_000).contains(&p50), "{p50}");
        assert!(
            w.max_ns >= 10_000_000 && w.max_ns <= 12_500_000,
            "{}",
            w.max_ns
        );
        assert_eq!(w.percentile_ns(100), w.max_ns);
    }
}
