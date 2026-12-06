//! CI-sized soak: the full pipeline under message loss, rotating partitions and breaker trips,
//! with every invariant counter at zero, the mempool drained and receipts upgraded to
//! GLOBALLY_FINAL only behind accepted windows. The long run is `ff-soak` (docs/evidence).

use ff_soak::{Soak, SoakConfig};

fn short(seed: u64) -> SoakConfig {
    SoakConfig {
        seed,
        load_ms: 8_000,
        drain_ms: 3_000,
        partition_every_ms: 2_500,
        partition_for_ms: 800,
        breaker_every_ms: 3_000,
        breaker_for_ms: 600,
        // Short partitions fall ~150 batches behind: keep less so catch-up needs a checkpoint.
        retain_batches: 75,
        ..SoakConfig::default()
    }
}

#[test]
fn short_soak_holds_every_invariant() {
    let mut s = Soak::new(short(42));
    let r = s.run();
    eprintln!("{}", serde_json::to_string_pretty(&r).unwrap());
    assert_eq!(r.violations.total(), 0, "{:?}", r.violations);
    assert!(r.mempool_left.iter().all(|&m| m == 0), "mempool drained");
    assert!(r.committed_requests > 50_000);
    // Bridge flows: deposits in, withdrawals out and paid on accepted windows. The accounting
    // invariants (chain heads, reserves, end-of-run balance) are among the counters above.
    let b = &r.bridge;
    assert!(b.deposits_consumed > 100 && b.deposits_consumed <= b.deposits_on_l1);
    assert!(
        b.unclaimed.iter().sum::<u128>() > 0,
        "unbound deposits stay unclaimed"
    );
    assert!(b.withdrawals > 20, "{b:?}");
    assert!(b.paid_out.iter().sum::<u128>() > 0, "{b:?}");
    // Forced inclusion: every queued entry is covered by the end of the drain, with both
    // verdicts, including entries whose signed request never reached the replicas.
    // Each forced-only account waits for L1 acceptance of its entry before queueing another
    // (the verifier caps pending entries per sender), so a short run queues about a dozen.
    let f = &b.forced;
    assert!(f.queued > 5, "{f:?}");
    assert_eq!(f.processed, f.queued, "{f:?}");
    assert!(f.applied > 0 && f.invalid > 0, "{f:?}");
    // Registrations: a late account's owner registers and what was held at its address moves
    // into the account; a copied tag, a repeat and an already-bound address change nothing.
    let g = &b.registrations;
    assert_eq!(
        (g.sent, g.processed, g.bound, g.refused),
        (4, 4, 1, 3),
        "{g:?}"
    );
    // Governed provisioning: the late accounts come from 2-of-3 signed records, a record for an
    // existing account is consumed without effect, an under-signed one is held by no replica.
    let c = &b.config;
    assert_eq!(
        (
            c.offered,
            c.offers_refused,
            c.consumed,
            c.accounts_created,
            c.refused
        ),
        (5, 1, 4, 3, 1),
        "{c:?}"
    );
    // Strict sequential nonces: a skipped or invalid request rejects whatever that client already
    // had in flight behind it. The client model resyncs; the share stays bounded.
    assert!(
        r.nonce_rejects * 4 < r.committed_requests,
        "stale-nonce share bounded"
    );
    assert!(r.windows >= 4 && r.windows_accepted >= 3);
    assert!(r.receipts_globally_final > 0);
    // Every committed request has exactly one receipt; accepted windows made them global.
    assert_eq!(
        r.receipts_globally_final + r.receipts_locally_final,
        r.committed_requests
    );
    // Realistic client mix (P5-4): most committed requests succeed.
    let ok = r.outcomes.get("Valid/ok").copied().unwrap_or(0);
    assert!(ok * 10 > r.committed_requests * 7, "{:?}", r.outcomes);
    assert!(r.firewall.quarantine > 0 && r.firewall.delay > 0 && r.firewall.breaker_trips >= 2);
    assert!(r.messages_dropped > 0);
    // Bounded retention: each replica holds at most the retained window plus the checkpoint
    // intervals not yet stable, and partitioned replicas came back by checkpoint transfer.
    let bound = (r.config.retain_batches + 2 * 25 + 2) as usize;
    for (i, [log, receipts, digests, roots, votes, snaps, _]) in r.retained.iter().enumerate() {
        assert!(*log <= bound, "replica {i} retains {log} batches");
        assert!(*roots <= bound + 1 && *receipts <= bound * 64 && *digests <= bound * 64);
        assert!(
            *votes <= 16 && *snaps <= 4,
            "replica {i}: {votes} vote sets, {snaps} snapshots"
        );
    }
    assert!(r.checkpoint_transfers > 0);
    // Exporter: every committed request counted, names in the ff_ namespace, no [TS] name.
    let t = s.telemetry();
    let get = |n: &str| match t.get(n) {
        Some(ff_telemetry::export::Value::Counter(v) | ff_telemetry::export::Value::Gauge(v)) => *v,
        other => panic!("{n}: {other:?}"),
    };
    assert_eq!(get("ff_seq_requests_total"), r.committed_requests);
    assert!(get("ff_seq_skipped_total") > 0);
    assert_eq!(
        get("ff_verdict_reads_total"),
        get("ff_verdict_fresh_total")
            + get("ff_verdict_stale_total")
            + get("ff_verdict_torn_total")
            + get("ff_verdict_missing_total")
    );
    assert_eq!(get("ff_invariant_violations"), 0);
    assert!(t.0.iter().all(|m| ff_telemetry::export::valid_name(m.name)));
    assert_eq!(ff_control_names_absent(&t.prometheus()), Ok(()));
    // Snapshot JSON never carries a [TS] name.
    let mut snap = s.snapshot();
    let text = snap.to_string();
    assert_eq!(ff_control_names_absent(&text), Ok(()));
    snap["neighborhood"]["n"] = 4.into();
}

fn ff_control_names_absent(text: &str) -> Result<(), String> {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../../config/ts-schema.json")).unwrap();
    for k in schema["keys"].as_array().unwrap() {
        let n = k["name"].as_str().unwrap();
        if text.contains(&format!("\"{n}\"")) || text.contains(&format!("ff_{n}")) {
            return Err(n.to_string());
        }
    }
    Ok(())
}

#[test]
fn same_seed_same_final_state() {
    let mut c = short(7);
    c.load_ms = 2_000;
    c.drain_ms = 1_500;
    let a = Soak::new(c.clone()).run();
    let b = Soak::new(c).run();
    assert_eq!(a.final_state_root, b.final_state_root);
    assert_eq!(a.committed_requests, b.committed_requests);
    assert_eq!(a.violations.total(), 0);
}

/// P5-5: the shared signature memo and up-front verification change wall time only. A run with
/// them and a run without give the same report, apart from timing and memory gauges.
#[test]
fn shared_verification_changes_nothing_but_speed() {
    let mut c = short(11);
    c.load_ms = 2_000;
    c.drain_ms = 1_500;
    let run = |threads: usize| {
        let mut v = serde_json::to_value(
            Soak::new(SoakConfig {
                verify_threads: threads,
                ..c.clone()
            })
            .run(),
        )
        .unwrap();
        let o = v.as_object_mut().unwrap();
        for k in ["rss_bytes", "wall_seconds_x1000"] {
            o.remove(k);
        }
        o["config"]
            .as_object_mut()
            .unwrap()
            .remove("verify_threads");
        v
    };
    let (off, on) = (run(0), run(4));
    assert_eq!(off, on);
    assert_eq!(on["violations"]["liveness_stall"], 0);
}

/// The L1 trace the contract replay (`contracts/test/SoakReplay.test.js`) runs in CI: a short
/// soak signing for the replay's verifier address. Regenerate with FF_WRITE_GOLDEN=1 when the
/// soak's behaviour changes on purpose.
#[test]
fn l1_trace_golden() {
    let mut s = Soak::new(SoakConfig {
        load_ms: 8_000,
        drain_ms: 3_000,
        verifier: ff_soak::REPLAY_VERIFIER,
        trace_l1: true,
        ..SoakConfig::default()
    });
    let r = s.run();
    assert_eq!(r.violations.total(), 0, "{:?}", r.violations);
    let t = s.l1_trace();
    let kinds = |k: &str| {
        t["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == k)
            .count()
    };
    assert!(kinds("deposit") > 100 && kinds("forced") > 5 && kinds("window") > 3);
    assert_eq!(kinds("register"), 4);
    assert_eq!(r.bridge.registrations.bound, 1);
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/test/golden/soak-l1-trace.json"
    );
    let text = serde_json::to_string(&t).unwrap() + "\n";
    if std::env::var_os("FF_WRITE_GOLDEN").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    assert!(
        std::fs::read_to_string(path).unwrap() == text,
        "soak L1 trace drifted (rerun with FF_WRITE_GOLDEN=1 if intended)"
    );
}
