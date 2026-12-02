//! Strategy runtime: fail-closed admission, envelope enforcement, suspension and re-admission,
//! module upgrade at a batch boundary across replicas, judgment records, risk-checked intents.

use ed25519_dalek::SigningKey;
use ff_attestor::sig::payload_digest;
use ff_book::{AccountLimits, Engine as Book, MarketCfg, Status as BookStatus};
use ff_crucible_harness::reference::reference_mm_wasm;
use ff_crucible_harness::strategy_corpus::{synthetic_strategy, CORPUS_MIX};
use ff_crucible_harness::{evaluate_with, Baseline, Evaluation, Submission};
use ff_crucible_score::ScoringParams;
use ff_strategy::admission::{admit_module, with_margin, Margins, SuspendReason};
use ff_strategy::cache::{CachedCredential, CredentialCache, CredentialUpdate, Deny, Envelope};
use ff_strategy::records::{ConfigRecord, JudgmentRecord, JudgmentReject};
use ff_strategy::{RuntimeEvent, StrategyRuntime};
use ff_wasm_runtime::{engine, module_hash, CostModel, HostInterface};
use ff_wire::{Kind, OrderType, Request, Side};

// ff:synthetic-begin: synthetic scoring parameters, envelope margins and suspension policy.
fn params() -> ScoringParams {
    ScoringParams {
        ece_bins: 15,
        n_min: 500,
        ece_bound_c_q6: 500_000,
        w1_q16: 39321,
        w2_q16: 26215,
        r_max_q16: 3 << 15,
    }
}
const MARGINS: Margins = Margins {
    mu_f_q16: 32_768,
    mu_m_q16: 32_768,
    violation_limit: 3,
    window: 100,
};
// ff:synthetic-end

const T0_S: u64 = 1_793_610_000;
const NS: u64 = 1_000_000_000;
const MM_ACCOUNT: u32 = 1;
const MARKET: u32 = 0;

fn evaluate_strategy(wasm: &[u8]) -> Evaluation {
    let corpus = synthetic_strategy(1, 4, 500, 2, CORPUS_MIX);
    evaluate_with(
        Submission {
            wasm,
            has_prob_outputs: false,
            expiry: T0_S + 90 * 86_400,
            submission_time: T0_S,
        },
        &corpus,
        &params(),
        Baseline {
            fuel_p99: 2_000,
            peak_pages: 1,
        },
        CostModel::V1,
        HostInterface::StrategyV1,
    )
    .unwrap()
}

fn credential(ev: &Evaluation) -> CachedCredential {
    let p = &ev.payload;
    CachedCredential {
        module_hash: p.module_hash,
        cost_model_id: p.cost_model_id,
        host_interface_id: p.host_interface_id,
        envelope: Envelope {
            fuel_p99: p.fuel_p99,
            peak_pages: p.peak_pages,
        },
        expiry_s: p.expiry,
        payload_digest: payload_digest(&p.encode()),
        revoked: false,
    }
}

fn update(height: u64, ts: u64, creds: Vec<CachedCredential>) -> CredentialUpdate {
    CredentialUpdate {
        l1_height: height,
        l1_timestamp_s: ts,
        credentials: creds,
    }
}

fn book() -> Book {
    let mut b = Book::new(16, 4096, 1 << 16, 15);
    b.config_add_market(MarketCfg {
        base: 0,
        quote: 1,
        window_lo: 900,
        window: 512,
        band_ticks: 0,
        maker_bps: 0,
        taker_bps: 0,
        open: true,
    });
    for a in 0..4 {
        b.config_account(
            a,
            AccountLimits {
                max_order_qty: 1_000,
                max_notional: 10_000_000,
                max_open_orders: 500,
            },
        );
        b.config_credit(a, 0, 1_000_000);
        b.config_credit(a, 1, 1_000_000_000);
    }
    b
}

fn client(b: &mut Book, a: u32, side: Side, px: u64, cref: u64) {
    let r = Request {
        trader_handle: a,
        nonce: b.nonce(a),
        market_id: MARKET,
        side,
        order_type: OrderType::Limit,
        kind: Kind::New,
        price_ticks: px,
        qty: 5,
        client_ref: cref,
        expires_at_ns: u64::MAX,
    };
    let o = b.apply(&r, ff_book::Verdict::Valid);
    assert!(!matches!(o.status, BookStatus::Rejected(_)), "{o:?}");
}

fn sweep(b: &mut Book, side: Side, px: u64, cref: u64) {
    let r = Request {
        trader_handle: 0,
        nonce: b.nonce(0),
        market_id: MARKET,
        side,
        order_type: OrderType::Ioc,
        kind: Kind::New,
        price_ticks: px,
        qty: 100,
        client_ref: 1_000_000 + cref,
        expires_at_ns: u64::MAX,
    };
    b.apply(&r, ff_book::Verdict::Valid);
}

fn runtime(seed: u8) -> StrategyRuntime {
    let mut rt = StrategyRuntime::new(engine().unwrap(), CostModel::V1, MARGINS, [seed; 32], 3_600);
    rt.add_vault_market(MARKET, MM_ACCOUNT, 0, 1);
    rt
}

#[test]
fn reference_mm_is_attestable_under_the_strategy_interface() {
    let ev = evaluate_strategy(&reference_mm_wasm());
    assert!(ev.parity());
    assert!(ev.critical.is_empty(), "{:?}", ev.critical);
    assert_eq!(ev.payload.host_interface_id, HostInterface::StrategyV1.id());
    assert_ne!(
        HostInterface::StrategyV1.id(),
        HostInterface::CrucibleV1.id()
    );
    assert!(
        ev.payload.n_pass * 100 / ev.payload.n_total >= 95,
        "{}",
        ev.payload.n_pass
    );
}

#[test]
fn admission_fails_closed() {
    let wasm = reference_mm_wasm();
    let h = module_hash(&wasm);
    let cred = credential(&evaluate_strategy(&wasm));
    let e = engine().unwrap();
    let try_admit = |cache: &CredentialCache,
                     cost: CostModel,
                     iface: HostInterface,
                     now: u64,
                     susp: &[[u8; 32]]| {
        admit_module(
            &e, &wasm, &h, cache, cost, iface, MARGINS, now, &[0; 32], susp,
        )
        .map(|_| ())
    };
    let mut cache = CredentialCache::new(3_600);
    // Empty cache.
    assert!(matches!(
        try_admit(&cache, CostModel::V1, HostInterface::StrategyV1, T0_S, &[]),
        Err(Deny::CacheStale { .. })
    ));
    cache.apply(&update(10, T0_S, vec![cred.clone()]));
    assert_eq!(
        try_admit(
            &cache,
            CostModel::V1,
            HostInterface::StrategyV1,
            T0_S + 60,
            &[]
        ),
        Ok(())
    );
    // Stale: no update for longer than max age.
    assert!(matches!(
        try_admit(
            &cache,
            CostModel::V1,
            HostInterface::StrategyV1,
            T0_S + 3_601,
            &[]
        ),
        Err(Deny::CacheStale { age_s: 3_601 })
    ));
    // Cost model or host interface drift.
    let mut other = CostModel::V1;
    other.fuel_per_virtual_ns += 1;
    assert_eq!(
        try_admit(&cache, other, HostInterface::StrategyV1, T0_S, &[]),
        Err(Deny::CostModelMismatch)
    );
    assert_eq!(
        try_admit(&cache, CostModel::V1, HostInterface::CrucibleV1, T0_S, &[]),
        Err(Deny::HostInterfaceMismatch)
    );
    // Wrong bytes for the hash.
    assert!(matches!(
        admit_module(
            &e,
            &wasm[..wasm.len() - 1],
            &h,
            &cache,
            CostModel::V1,
            HostInterface::StrategyV1,
            MARGINS,
            T0_S,
            &[0; 32],
            &[]
        ),
        Err(Deny::ModuleBytesMismatch)
    ));
    // Expired, revoked, unknown.
    let mut c2 = cache.clone();
    c2.apply(&update(11, cred.expiry_s - 10, vec![]));
    assert_eq!(
        try_admit(
            &c2,
            CostModel::V1,
            HostInterface::StrategyV1,
            cred.expiry_s,
            &[]
        ),
        Err(Deny::Expired)
    );
    let mut c3 = cache.clone();
    c3.apply(&update(
        12,
        T0_S,
        vec![CachedCredential {
            revoked: true,
            ..cred.clone()
        }],
    ));
    assert_eq!(
        try_admit(&c3, CostModel::V1, HostInterface::StrategyV1, T0_S, &[]),
        Err(Deny::Revoked)
    );
    // Suspended under this credential.
    assert_eq!(
        try_admit(
            &cache,
            CostModel::V1,
            HostInterface::StrategyV1,
            T0_S,
            &[cred.payload_digest]
        ),
        Err(Deny::SuspendedUnderCredential)
    );
    let mut c4 = CredentialCache::new(3_600);
    c4.apply(&update(10, T0_S, vec![]));
    assert_eq!(
        try_admit(&c4, CostModel::V1, HostInterface::StrategyV1, T0_S, &[]),
        Err(Deny::NotFound)
    );
}

#[test]
fn envelope_is_derived_from_the_credential_with_margins() {
    assert_eq!(with_margin(1_000, 32_768), 1_500);
    assert_eq!(with_margin(3, 32_768), 5); // ceil(4.5)
    assert_eq!(with_margin(7, 0), 7);
}

/// Feeds the same sequenced stream to several replicas; returns per-replica observations.
fn drive(
    n_replicas: u8,
    upgrade_to: Option<Vec<u8>>,
) -> Vec<(Vec<String>, [u8; 32], Vec<RuntimeEvent>)> {
    let v1 = reference_mm_wasm();
    let cred1 = credential(&evaluate_strategy(&v1));
    let v2 = upgrade_to.clone();
    let cred2 = v2.as_ref().map(|w| credential(&evaluate_strategy(w)));
    (0..n_replicas)
        .map(|_| {
            // Same runtime seed on every replica: it is part of the replicated configuration.
            let mut rt = runtime(42);
            let mut b = book();
            let h1 = rt.store_module(v1.clone());
            let h2 = v2.clone().map(|w| rt.store_module(w));
            let mut seen = Vec::new();
            let mut event_id = 0u64;
            for batch in 0..30u64 {
                let bt = (T0_S + batch) * NS;
                rt.on_batch_boundary(batch);
                if batch == 1 {
                    let mut creds = vec![cred1.clone()];
                    creds.extend(cred2.clone());
                    rt.apply_credential_update(&update(100, T0_S, creds));
                    rt.apply_config(
                        &ConfigRecord::ModuleUpgrade {
                            market: MARKET,
                            module_hash: h1,
                            activate_at_batch: 3,
                            account: MM_ACCOUNT,
                        },
                        bt,
                    );
                }
                if batch == 8 {
                    if let Some(h2) = h2 {
                        rt.apply_config(
                            &ConfigRecord::ModuleUpgrade {
                                market: MARKET,
                                module_hash: h2,
                                activate_at_batch: 10,
                                account: MM_ACCOUNT,
                            },
                            bt,
                        );
                    }
                }
                // Clients post a fresh spread of varying width; account 0 then sweeps both sides.
                let gap = 3 + (batch * 7) % 20;
                client(&mut b, 2, Side::Buy, 1_000, batch * 2 + 1);
                client(&mut b, 3, Side::Sell, 1_000 + gap, batch * 2 + 2);
                event_id += 1;
                for (r, o) in rt.on_event(MARKET, event_id, bt, &mut b) {
                    seen.push(format!(
                        "b{batch} {:?} {} {} -> {:?}",
                        r.side, r.price_ticks, r.client_ref, o.status
                    ));
                }
                sweep(&mut b, Side::Sell, 900, batch * 2 + 1);
                sweep(&mut b, Side::Buy, 1_400, batch * 2 + 2);
            }
            (seen, b.state_root(), rt.events.clone())
        })
        .collect()
}

#[test]
fn replicas_agree_and_upgrade_switches_at_the_same_batch() {
    // v2 quotes 2 ticks inside instead of 1 (param default changed in the module).
    let v2 = wat::parse_str(ff_crucible_harness::reference::REFERENCE_MM_WAT.replace(
        "(then (local.set $spread (i64.const 1))))",
        "(then (local.set $spread (i64.const 2))))",
    ))
    .unwrap();
    let runs = drive(4, Some(v2));
    for r in &runs[1..] {
        assert_eq!(r.0, runs[0].0, "identical module requests and outcomes");
        assert_eq!(r.1, runs[0].1, "identical book state root");
        assert_eq!(r.2, runs[0].2, "identical runtime events");
    }
    let ev = &runs[0].2;
    assert!(ev
        .iter()
        .any(|e| matches!(e, RuntimeEvent::Activated { batch: 3, .. })));
    assert!(ev
        .iter()
        .any(|e| matches!(e, RuntimeEvent::Activated { batch: 10, .. })));
    // Nothing quoted before activation; v1 quotes bid+1 before batch 10, v2 quotes bid+2 after.
    let reqs = &runs[0].0;
    assert!(reqs
        .iter()
        .all(|s| !s.starts_with("b0 ") && !s.starts_with("b1 ") && !s.starts_with("b2 ")));
    assert!(
        reqs.iter().any(|s| s.starts_with("b5 Buy 1001 ")),
        "{reqs:#?}"
    ); // bid 1000 + 1
    assert!(
        reqs.iter().any(|s| s.starts_with("b9 Buy 1001 ")),
        "{reqs:#?}"
    );
    assert!(
        reqs.iter().any(|s| s.starts_with("b10 Buy 1002 ")),
        "{reqs:#?}"
    ); // v2: bid + 2
    assert!(
        reqs.iter().all(|s| !s.contains(" -> Rejected")),
        "{reqs:#?}"
    );
}

#[test]
fn breaches_suspend_after_v_and_readmission_needs_a_new_credential() {
    // Burns fuel far beyond its envelope when the spread is wide.
    let greedy_src = ff_crucible_harness::reference::REFERENCE_MM_WAT.replace(
        "(i64.rem_u (i64.sub (local.get $ask) (local.get $bid)) (i64.const 256))",
        "(i64.mul (i64.rem_u (i64.sub (local.get $ask) (local.get $bid)) (i64.const 256)) (i64.const 50))",
    );
    let greedy = wat::parse_str(&greedy_src).unwrap();
    // Its credential is attested on the reference profile (a lying envelope).
    let mut cred = credential(&evaluate_strategy(&reference_mm_wasm()));
    cred.module_hash = module_hash(&greedy);
    let mut rt = runtime(1);
    let mut b = book();
    let h = rt.store_module(greedy);
    rt.apply_credential_update(&update(1, T0_S, vec![cred.clone()]));
    rt.apply_config(
        &ConfigRecord::ModuleUpgrade {
            market: MARKET,
            module_hash: h,
            activate_at_batch: 1,
            account: MM_ACCOUNT,
        },
        T0_S * NS,
    );
    rt.on_batch_boundary(1);
    for i in 0..10u64 {
        client(&mut b, 2, Side::Buy, 950, 100 + i * 2);
        client(&mut b, 3, Side::Sell, 1_100, 101 + i * 2);
        let out = rt.on_event(MARKET, i, (T0_S + i) * NS, &mut b);
        assert!(out.is_empty(), "breach → baseline output (no orders)");
    }
    let violations = rt
        .events
        .iter()
        .filter(|e| matches!(e, RuntimeEvent::Violation { .. }))
        .count();
    assert_eq!(violations, 4, "V = 3 tolerated, the 4th suspends");
    assert!(rt.events.iter().any(|e| matches!(
        e,
        RuntimeEvent::Suspended {
            reason: SuspendReason::TooManyViolations,
            ..
        }
    )));
    assert_eq!(rt.active_module(MARKET), Some((h, false)));
    // Same credential: denied.
    rt.apply_config(
        &ConfigRecord::ModuleUpgrade {
            market: MARKET,
            module_hash: h,
            activate_at_batch: 2,
            account: MM_ACCOUNT,
        },
        (T0_S + 20) * NS,
    );
    assert!(matches!(
        rt.events.last(),
        Some(RuntimeEvent::AdmissionDenied {
            deny: Deny::SuspendedUnderCredential,
            ..
        })
    ));
    // A new credential (new digest, honest envelope) re-admits.
    let honest = CachedCredential {
        envelope: Envelope {
            fuel_p99: 1_000_000,
            peak_pages: 1,
        },
        payload_digest: [7; 32],
        ..cred
    };
    rt.apply_credential_update(&update(2, T0_S + 20, vec![honest]));
    rt.apply_config(
        &ConfigRecord::ModuleUpgrade {
            market: MARKET,
            module_hash: h,
            activate_at_batch: 3,
            account: MM_ACCOUNT,
        },
        (T0_S + 21) * NS,
    );
    rt.on_batch_boundary(3);
    assert_eq!(rt.active_module(MARKET), Some((h, true)));
}

#[test]
fn a_trap_suspends_immediately() {
    let trap = wat::parse_str(
        r#"(module (import "ff" "read_book" (func $b (param i32 i32) (result i32)))
             (memory (export "memory") 1)
             (func (export "process") (result i32) (drop (call $b (i32.const 0) (i32.const 32))) unreachable))"#,
    )
    .unwrap();
    let mut cred = credential(&evaluate_strategy(&reference_mm_wasm()));
    cred.module_hash = module_hash(&trap);
    let mut rt = runtime(1);
    let mut b = book();
    let h = rt.store_module(trap);
    rt.apply_credential_update(&update(1, T0_S, vec![cred]));
    rt.apply_config(
        &ConfigRecord::ModuleUpgrade {
            market: MARKET,
            module_hash: h,
            activate_at_batch: 0,
            account: MM_ACCOUNT,
        },
        T0_S * NS,
    );
    rt.on_batch_boundary(0);
    assert!(rt.on_event(MARKET, 1, T0_S * NS, &mut b).is_empty());
    assert!(rt.events.iter().any(|e| matches!(
        e,
        RuntimeEvent::Suspended {
            reason: SuspendReason::Trap,
            ..
        }
    )));
    assert!(rt.on_event(MARKET, 2, T0_S * NS, &mut b).is_empty());
}

#[test]
fn judgment_records_are_verified_replayed_and_expire() {
    let wasm = reference_mm_wasm();
    let cred = credential(&evaluate_strategy(&wasm));
    let mut rt = runtime(3);
    let mut b = book();
    let h = rt.store_module(wasm);
    let adapter = SigningKey::from_bytes(&[11; 32]);
    rt.policy.providers.insert(1, adapter.verifying_key());
    rt.policy.allowed_models.push((1, 4));
    rt.policy.max_capture_age_ns = 2 * NS;
    rt.apply_credential_update(&update(1, T0_S, vec![cred]));
    rt.apply_config(
        &ConfigRecord::ModuleUpgrade {
            market: MARKET,
            module_hash: h,
            activate_at_batch: 0,
            account: MM_ACCOUNT,
        },
        T0_S * NS,
    );
    rt.on_batch_boundary(0);

    let base = JudgmentRecord {
        provider_id: 1,
        model_version: 4,
        question_id: 7,
        capture_time_ns: T0_S * NS,
        expires_at_ns: (T0_S + 5) * NS,
        value_q16: -65_536,
        conf_q16: 60_000,
        signature: [0; 64],
    };
    let bt = T0_S * NS + 1_000;
    assert_eq!(
        rt.apply_judgment(base.clone(), bt),
        Err(JudgmentReject::BadSignature)
    );
    assert_eq!(
        rt.apply_judgment(
            JudgmentRecord {
                model_version: 5,
                ..base.clone()
            }
            .signed(&adapter),
            bt
        ),
        Err(JudgmentReject::ModelNotAllowed)
    );
    assert_eq!(
        rt.apply_judgment(base.clone().signed(&adapter), (T0_S + 3) * NS),
        Err(JudgmentReject::Stale)
    );
    assert_eq!(
        rt.apply_judgment(base.clone().signed(&adapter), T0_S * NS - 1),
        Err(JudgmentReject::CapturedAfterBatch)
    );
    rt.apply_judgment(base.clone().signed(&adapter), bt)
        .unwrap();

    client(&mut b, 2, Side::Buy, 990, 1);
    client(&mut b, 3, Side::Sell, 1_010, 2);
    // Negative sequenced judgment: the module pauses.
    assert!(rt.on_event(MARKET, 1, bt, &mut b).is_empty());
    // After expiry the value reads as None and quoting resumes.
    let out = rt.on_event(MARKET, 2, (T0_S + 5) * NS, &mut b);
    assert_eq!(out.len(), 2);
    assert!(
        out.iter()
            .all(|(_, o)| matches!(o.status, BookStatus::Accepted)),
        "{out:?}"
    );
}

#[test]
fn module_intents_go_through_the_same_risk_checks() {
    // Emits one huge order (over the account's max_order_qty) and one malformed intent.
    let w = wat::parse_str(
        r#"(module (import "ff" "emit_order" (func $o (param i32 i32) (result i32)))
             (memory (export "memory") 1)
             (func (export "process") (result i32)
               (i32.store8 (i32.const 1) (i32.const 0))
               (i32.store8 (i32.const 2) (i32.const 0))
               (i64.store (i32.const 8) (i64.const 1000))
               (i64.store (i32.const 16) (i64.const 1000000))
               (i64.store (i32.const 24) (i64.const 9))
               (drop (call $o (i32.const 0) (i32.const 32)))
               (i32.store8 (i32.const 33) (i32.const 9))
               (drop (call $o (i32.const 32) (i32.const 32)))
               (drop (call $o (i32.const 0) (i32.const 31)))
               (i32.const 0)))"#,
    )
    .unwrap();
    let mut cred = credential(&evaluate_strategy(&reference_mm_wasm()));
    cred.module_hash = module_hash(&w);
    let mut rt = runtime(1);
    let mut b = book();
    let h = rt.store_module(w);
    rt.apply_credential_update(&update(1, T0_S, vec![cred]));
    rt.apply_config(
        &ConfigRecord::ModuleUpgrade {
            market: MARKET,
            module_hash: h,
            activate_at_batch: 0,
            account: MM_ACCOUNT,
        },
        T0_S * NS,
    );
    rt.on_batch_boundary(0);
    let out = rt.on_event(MARKET, 1, T0_S * NS, &mut b);
    assert_eq!(
        out.len(),
        1,
        "the malformed intent is dropped; the wrong-length one never emitted"
    );
    assert_eq!(
        out[0].1.status,
        BookStatus::Rejected(ff_book::RejectReason::QtyLimit)
    );
    assert!(rt
        .events
        .iter()
        .any(|e| matches!(e, RuntimeEvent::MalformedIntents { count: 1, .. })));
}

#[test]
fn strategy_imports_are_forbidden_under_the_crucible_interface() {
    let e = engine().unwrap();
    assert!(matches!(
        ff_wasm_runtime::admit(&e, &reference_mm_wasm(), CostModel::V1),
        Err(ff_wasm_runtime::RuntimeError::ForbiddenImport(_))
    ));
}

struct View(std::collections::BTreeMap<u64, (u64, Vec<CachedCredential>)>);
impl ff_strategy::cache::FinalizedRegistry for View {
    fn credential_at(&self, h: u64, m: &[u8; 32]) -> Option<CachedCredential> {
        self.0
            .get(&h)?
            .1
            .iter()
            .find(|c| &c.module_hash == m)
            .cloned()
    }
    fn timestamp_at(&self, h: u64) -> Option<u64> {
        self.0.get(&h).map(|x| x.0)
    }
}

#[test]
fn followers_reject_credential_updates_that_do_not_match_their_registry_view() {
    use ff_strategy::cache::{verify_update, UpdateReject};
    let cred = credential(&evaluate_strategy(&reference_mm_wasm()));
    let view = View([(100, (T0_S, vec![cred.clone()]))].into_iter().collect());
    let cache = CredentialCache::new(3_600);
    assert_eq!(
        verify_update(&update(100, T0_S, vec![cred.clone()]), &cache, &view),
        Ok(())
    );
    assert_eq!(
        verify_update(&update(100, T0_S + 1, vec![cred.clone()]), &cache, &view),
        Err(UpdateReject::TimestampMismatch)
    );
    let forged = CachedCredential {
        envelope: Envelope {
            fuel_p99: u64::MAX / 2,
            peak_pages: 256,
        },
        ..cred.clone()
    };
    assert_eq!(
        verify_update(&update(100, T0_S, vec![forged]), &cache, &view),
        Err(UpdateReject::Mismatch(cred.module_hash))
    );
    let mut c2 = CredentialCache::new(3_600);
    c2.apply(&update(100, T0_S, vec![]));
    assert!(matches!(
        verify_update(&update(100, T0_S, vec![]), &c2, &view),
        Err(UpdateReject::HeightNotMonotonic { .. })
    ));
}
