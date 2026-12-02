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
    // Strict sequential nonces: a skipped or invalid request rejects whatever that client already
    // had in flight behind it. The client model resyncs; the share stays bounded.
    assert!(
        r.nonce_rejects * 4 < r.committed_requests,
        "stale-nonce share bounded"
    );
    assert!(r.windows >= 4 && r.windows_accepted >= 3);
    assert!(r.receipts_globally_final > 0);
    assert!(r.receipts_globally_final < r.receipts_globally_final + r.receipts_locally_final);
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
        if text.contains(&format!("\"{n}\"")) {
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
