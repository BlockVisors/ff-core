use ff_ingress::{
    admit, Disposition, Hysteresis, Supervisor, VerdictTable, VerdictWrite, GLOBAL_KEY,
};
use std::sync::atomic::Ordering;

fn w(key: u64, h: Hysteresis) -> VerdictWrite {
    VerdictWrite {
        model_version: 1,
        key,
        snapshot_time_ns: 1_000,
        ttl_ns: 1_000_000,
        score_q16: 0,
        conf_q16: 0,
        overlay: 0,
        label: 0,
        key_class: 0,
        hysteresis: h,
    }
}
const HARD: u32 = 60_000;
const SOFT: u32 = 30_000;

#[test]
fn disposition_rules_in_order() {
    let t = VerdictTable::new(256, 8, 3);
    let s = Supervisor::default();
    // No verdicts at all: deterministic fallback, never waits on a model.
    assert_eq!(
        admit(0, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Fallback
    );
    assert_eq!(
        admit(SOFT, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Delay
    );
    assert_eq!(
        admit(HARD, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Quarantine
    );
    t.write(&w(10, Hysteresis::Clear), 1_500).unwrap();
    assert_eq!(
        admit(0, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Forward
    );
    t.write(&w(20, Hysteresis::Watch), 1_500).unwrap();
    assert_eq!(
        admit(0, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Delay
    );
    t.write(&w(GLOBAL_KEY, Hysteresis::Confirmed), 1_500)
        .unwrap();
    assert_eq!(
        admit(0, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Quarantine
    );
    // Breaker open: classifier-driven quarantine suspended.
    s.breaker_open.store(true, Ordering::Release);
    assert_eq!(
        admit(0, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Delay
    );
    // Clock invalid: everything treated expired -> fallback.
    s.clock_invalid.store(true, Ordering::Release);
    assert_eq!(
        admit(0, HARD, SOFT, &t, &s, 10, 20, 2_000),
        Disposition::Fallback
    );
    // Past TTL: fallback again.
    s.clock_invalid.store(false, Ordering::Release);
    assert_eq!(
        admit(0, HARD, SOFT, &t, &s, 10, 20, 2_000_000),
        Disposition::Fallback
    );
}

/// Development-VM measurement of the three-lookup admit path. NOT reference hardware: the
/// numbers are for regression tracking only and are never published (A13).
#[test]
fn admit_latency_on_dev_vm() {
    let t = VerdictTable::new(1 << 16, 8, 3);
    let full = (1..=40_000u64)
        .filter(|&k| {
            t.write(
                &w(
                    k,
                    if k % 50 == 0 {
                        Hysteresis::Watch
                    } else {
                        Hysteresis::Clear
                    },
                ),
                1_500,
            )
            .is_err()
        })
        .count();
    eprintln!("writer dropped {full} of 40000 at 61% load with max_probe 8 (entries age out; readers fall back)");
    let s = Supervisor::default();
    let n = 200_000usize;
    let mut lat = Vec::with_capacity(n);
    let mut sink = 0u64;
    for i in 0..n {
        let a = std::time::Instant::now();
        let d = admit(
            0,
            HARD,
            SOFT,
            &t,
            &s,
            1 + (i as u64 * 7919) % 60_000,
            1 + (i as u64 * 104_729) % 60_000,
            2_000,
        );
        lat.push(a.elapsed().as_nanos() as u64);
        sink += d as u64;
    }
    lat.sort_unstable();
    let p = |q: usize| lat[(n * q).div_ceil(1000).max(1) - 1];
    eprintln!(
        "admit() 3-lookup latency on dev VM (ns): p50={} p99={} p99.9={} (sink {sink})",
        p(500),
        p(990),
        p(999)
    );
}
