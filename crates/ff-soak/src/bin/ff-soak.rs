//! `ff-soak [load_seconds] [seed]`: run the end-to-end soak and print the JSON report.
//! `FF_SOAK_VERIFY_THREADS=0` turns off the shared signature memo (same results, slower).
//! `FF_SOAK_FORCED_EVERY_MS=0` turns off forced-inclusion traffic (or sets its interval).
//! `FF_SOAK_TRACE=<file>` writes the L1 trace for a contract replay
//! (`contracts/test/SoakReplay.test.js`); `FF_SOAK_VERIFIER=0x…` sets the verifier address the
//! replicas sign for (the replay's deployment address).
//! Exits non-zero if any invariant counter is non-zero or the mempool did not drain.

use ff_soak::{Soak, SoakConfig};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let load_s: u64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(60);
    let seed: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0x5eed);
    let cfg = SoakConfig {
        seed,
        load_ms: load_s * 1_000,
        ..SoakConfig::default()
    };
    let cfg = match std::env::var("FF_SOAK_VERIFY_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        Some(t) => SoakConfig {
            verify_threads: t,
            ..cfg
        },
        None => cfg,
    };
    let mut cfg = cfg;
    if let Some(ms) = std::env::var("FF_SOAK_FORCED_EVERY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        cfg.bridge.forced_every_ms = ms;
    }
    let trace_path = std::env::var("FF_SOAK_TRACE").ok();
    cfg.trace_l1 = trace_path.is_some();
    if let Ok(v) = std::env::var("FF_SOAK_VERIFIER") {
        cfg.verifier = ff_soak::parse_address(&v).expect("FF_SOAK_VERIFIER: 0x + 40 hex digits");
    }
    let mut s = Soak::new(cfg);
    let mut next = 10_000;
    while !s.done() {
        s.step();
        if s.elapsed_ms >= next {
            eprintln!(
                "virtual {}s: committed {} requests, {} windows, rss {} MiB, violations {}",
                s.elapsed_ms / 1_000,
                s.committed_requests,
                s.windows_total,
                ff_soak::rss_bytes().unwrap_or(0) >> 20,
                s.violations.total()
            );
            next += 10_000;
        }
    }
    let r = s.run();
    if let Some(p) = trace_path {
        let t = serde_json::to_string(&s.l1_trace()).expect("serializable");
        std::fs::write(&p, t + "\n").expect("write trace");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&r).expect("serializable")
    );
    let ok = r.violations.total() == 0 && r.mempool_left.iter().all(|&m| m == 0);
    std::process::exit(if ok { 0 } else { 1 });
}
