//! Phase 2 gates for the Family 1 warm path. Timing figures are from a shared dev VM and are
//! regression baselines only (A13).

use ff_book::{AccountLimits, Engine, MarketCfg};
use ff_ingress::{admit, Disposition, Hysteresis, Supervisor, VerdictTable};
use ff_judgment::calib::{brier_ppm, ece, table, Calibration};
use ff_judgment::encoder::{OwnedEncoder, Weights};
use ff_judgment::hysteresis::HystParams;
use ff_judgment::shadow::{shadow_execute, CalibrationStore};
use ff_judgment::supervisor::{SupParams, SupervisorTask, TripReason};
use ff_judgment::swap::{accept, Acceptance, CandidateReport, ConfigCell, Rejected};
use ff_judgment::writer::{check_ttl, ActiveModel, ConfigError, Timing, Writer};
use ff_judgment_api::*;
use ff_wire::{Kind, OrderType, Request, Side};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MS: u64 = 1_000_000;

// ff:synthetic-begin (synthetic weights, thresholds and supervisor parameters for tests only)
fn weights(bias: i32) -> Weights {
    let h = 8;
    let w_embed = (0..h * FEATURES)
        .map(|i| {
            if i % FEATURES == 0 {
                6
            } else if i % 3 == 0 {
                1
            } else {
                0
            }
        })
        .collect();
    Weights {
        hidden: h,
        w_embed,
        b_embed: vec![-120; h],
        ctx_q8: 0,
        w_head: vec![3; h],
        b_head: bias,
        head_shift: 6,
        label_threshold_q16: 32_768,
    }
}
fn encoder(version: u32, bias: i32) -> Arc<dyn JudgmentProvider> {
    Arc::new(OwnedEncoder {
        version: ModelVersion(version),
        w: weights(bias),
        deadline: Duration::from_millis(5),
    })
}
fn baseline() -> ActiveModel {
    ActiveModel {
        provider: Arc::new(DeterministicBaseline {
            version: ModelVersion(900),
            weights_q16: [4, 1, 1, 1, 1, 1],
            label_threshold_q16: 40_000,
        }),
        calibration: Calibration::Identity,
        qualify_q16: 45_000,
        hyst: HystParams { n: 2, m: 2 },
    }
}
fn model(version: u32, bias: i32) -> ActiveModel {
    ActiveModel {
        provider: encoder(version, bias),
        calibration: Calibration::Identity,
        qualify_q16: 49_000,
        hyst: HystParams { n: 3, m: 3 },
    }
}
fn sup_params() -> SupParams {
    SupParams {
        window_ns: 1_000 * MS,
        buckets: 10,
        f_max_q16: 6_554,
        f_re_q16: 3_277,
        ece_max_ppm: 150_000,
        ece_window: 400,
        ece_bins: 10,
        resync_frames: 3,
    }
}
// ff:synthetic-end

/// A frame with `toxic` flows (high rate feature) and benign ones.
fn frame(t: u64, toxic: &[u64], benign: &[u64]) -> SnapshotFrame {
    let mut flows: Vec<FlowFeatures> = toxic
        .iter()
        .map(|&k| FlowFeatures {
            key: k,
            f: [60_000, 50_000, 40_000, 20_000, 30_000, 10_000],
        })
        .collect();
    flows.extend(benign.iter().map(|&k| FlowFeatures {
        key: k,
        f: [5_000, 2_000, 1_000, 1_000, 3_000, 1_000],
    }));
    SnapshotFrame {
        snapshot_time_ns: t,
        flows,
        baseline_flows: benign.len(),
    }
}

#[test]
fn encoder_separates_and_respects_token_cap() {
    let e = encoder(1, 0);
    let r = e.evaluate(&frame(1, &[1, 2], &[3, 4])).unwrap();
    let s: Vec<u16> = r.verdicts.iter().map(|v| v.score_q16).collect();
    assert!(
        s[0] > 49_000 && s[1] > 49_000 && s[2] < 40_000 && s[3] < 40_000,
        "{s:?}"
    );
    let too_big = SnapshotFrame {
        snapshot_time_ns: 1,
        flows: vec![
            FlowFeatures {
                key: 1,
                f: [0; FEATURES]
            };
            MAX_FLOWS + 1
        ],
        baseline_flows: 0,
    };
    assert!(matches!(
        e.evaluate(&too_big),
        Err(ProviderError::BadFrame(_))
    ));
}

#[test]
fn ttl_rule_is_enforced() {
    assert_eq!(
        check_ttl(
            &Timing {
                delta_ns: 100 * MS,
                m_missed_cycles: 2,
                ttl_ns: 300 * MS
            },
            5 * MS
        ),
        Err(ConfigError::TtlTooShort { min_ns: 305 * MS })
    );
    assert!(check_ttl(
        &Timing {
            delta_ns: 100 * MS,
            m_missed_cycles: 2,
            ttl_ns: 305 * MS
        },
        5 * MS
    )
    .is_ok());
}

#[test]
fn pipeline_confirms_toxic_flow_and_admit_quarantines_it() {
    let table_ = Arc::new(VerdictTable::new(1 << 12, 8, 3));
    let cell = Arc::new(ConfigCell::new(model(1, 0)));
    let timing = Timing {
        delta_ns: 100 * MS,
        m_missed_cycles: 2,
        ttl_ns: 400 * MS,
    };
    let mut w = Writer::new(table_.clone(), cell, baseline(), timing).unwrap();
    let sup = Supervisor::default();
    for i in 1..=3u64 {
        let st = w.cycle(
            &frame(i * 100 * MS, &[11], &[12]),
            i * 100 * MS + MS,
            |_| MS,
        );
        assert!(!st.used_fallback && st.written == 2);
    }
    assert_eq!(w.state(11), Hysteresis::Confirmed);
    assert_eq!(w.state(12), Hysteresis::Clear);
    let now = 300 * MS + 2 * MS;
    assert_eq!(
        admit(0, 60_000, 30_000, &table_, &sup, 11, 99, now),
        Disposition::Quarantine
    );
    assert_eq!(
        admit(0, 60_000, 30_000, &table_, &sup, 12, 99, now),
        Disposition::Forward
    );
    // Breaker open: classifier-driven quarantine suspended; per the admit() order a CONFIRMED key
    // then falls through to the pre-filter rules (forward unless soft/hard thresholds trip).
    sup.breaker_open.store(true, Ordering::Release);
    assert_eq!(
        admit(0, 60_000, 30_000, &table_, &sup, 11, 99, now),
        Disposition::Forward
    );
    assert_eq!(
        admit(30_000, 60_000, 30_000, &table_, &sup, 11, 99, now),
        Disposition::Delay
    );
    // Writer stops (crash drill): entries expire at snapshot + TTL, then admit falls back.
    assert_eq!(
        admit(
            0,
            60_000,
            30_000,
            &table_,
            &sup,
            11,
            99,
            300 * MS + 400 * MS
        ),
        Disposition::Fallback
    );
}

#[test]
fn provider_down_drill_falls_back_within_one_cycle() {
    struct Down;
    impl JudgmentProvider for Down {
        fn id(&self) -> ProviderId {
            ProviderId(77)
        }
        fn pinned_version(&self) -> ModelVersion {
            ModelVersion(77)
        }
        fn deadline(&self) -> Duration {
            Duration::from_millis(5)
        }
        fn evaluate(&self, _: &SnapshotFrame) -> Result<RawVerdicts, ProviderError> {
            Err(ProviderError::Unavailable)
        }
    }
    let table_ = Arc::new(VerdictTable::new(1 << 12, 8, 3));
    let cell = Arc::new(ConfigCell::new(ActiveModel {
        provider: Arc::new(Down),
        ..model(1, 0)
    }));
    let timing = Timing {
        delta_ns: 100 * MS,
        m_missed_cycles: 2,
        ttl_ns: 400 * MS,
    };
    let mut w = Writer::new(table_.clone(), cell.clone(), baseline(), timing).unwrap();
    let st = w.cycle(&frame(100 * MS, &[21], &[22]), 101 * MS, |_| MS);
    assert!(
        st.used_fallback && st.written == 2,
        "baseline verdicts written in the same cycle"
    );
    // A late primary (past its deadline D) is also discarded in favour of the baseline.
    cell.activate(Arc::new(model(2, 0)), 0);
    let st = w.cycle(&frame(200 * MS, &[21], &[22]), 201 * MS, |_| 6 * MS);
    assert!(st.used_fallback);
    let st = w.cycle(&frame(300 * MS, &[21], &[22]), 301 * MS, |_| 4 * MS);
    assert!(!st.used_fallback);
}

#[test]
fn breaker_trips_on_injected_miscalibration_and_rearms() {
    let sup = Supervisor::default();
    let mut s = SupervisorTask::new(sup_params());
    // Well-calibrated period: outcomes drawn at the stated probability.
    let mut x = 0x1234_5678u64;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % 65_536
    };
    for _ in 0..400 {
        let p = rnd() as u16;
        let y = rnd() < p as u64;
        s.record_outcome(p, y);
    }
    s.evaluate(MS, &sup);
    assert!(
        !sup.breaker_open.load(Ordering::Acquire),
        "calibrated model must not trip (ECE {:?})",
        s.drift_ppm()
    );
    // Inject a miscalibrated model: says 0.95, right 40% of the time.
    for i in 0..400 {
        s.record_outcome(62_259, i % 5 < 2);
    }
    s.evaluate(2 * MS, &sup);
    assert!(sup.breaker_open.load(Ordering::Acquire));
    assert_eq!(s.trips.last().unwrap().1, TripReason::CalibrationDrift);
    // Back to calibrated outcomes, but re-arm needs a full window below F_re.
    for _ in 0..400 {
        let p = rnd() as u16;
        let y = rnd() < p as u64;
        s.record_outcome(p, y);
    }
    s.evaluate(3 * MS, &sup);
    assert!(
        sup.breaker_open.load(Ordering::Acquire),
        "no instant re-arm"
    );
    s.evaluate(1_200 * MS, &sup);
    assert!(
        !sup.breaker_open.load(Ordering::Acquire),
        "re-armed after a full quiet window"
    );
}

#[test]
fn breaker_trips_on_quarantine_fraction() {
    let sup = Supervisor::default();
    let mut s = SupervisorTask::new(sup_params());
    for i in 0..10 {
        s.record_dispositions(i * 100 * MS, 2, 100);
        s.evaluate(i * 100 * MS, &sup);
    }
    assert!(!sup.breaker_open.load(Ordering::Acquire));
    s.record_dispositions(1_000 * MS, 200, 300); // spike: fraction jumps over 10%
    s.evaluate(1_000 * MS, &sup);
    assert!(sup.breaker_open.load(Ordering::Acquire));
    assert_eq!(s.trips.last().unwrap().1, TripReason::QuarantineFraction);
}

#[test]
fn clock_regression_invalidates_then_resyncs() {
    let sup = Supervisor::default();
    let mut s = SupervisorTask::new(sup_params());
    s.observe_snapshot(1_000, &sup);
    s.observe_snapshot(900, &sup);
    assert!(sup.clock_invalid.load(Ordering::Acquire));
    for t in [1_100, 1_200] {
        s.observe_snapshot(t, &sup);
    }
    assert!(sup.clock_invalid.load(Ordering::Acquire));
    s.observe_snapshot(1_300, &sup);
    assert!(!sup.clock_invalid.load(Ordering::Acquire));
}

#[test]
fn standby_acceptance_rules() {
    let a = Acceptance {
        ece_max_ppm: 50_000,
        brier_max_ppm: 200_000,
        agreement_min_q16: 58_982,
        p99_max_ns: 5 * MS,
    };
    let ok = CandidateReport {
        ece_ppm: 30_000,
        brier_ppm: 150_000,
        high_score_agreement_q16: 62_000,
        p99_ns: 2 * MS,
        calibration_ok: true,
    };
    assert!(accept(&ok, &a).is_ok());
    assert_eq!(
        accept(
            &CandidateReport {
                ece_ppm: 60_000,
                ..ok
            },
            &a
        ),
        Err(Rejected::Ece(60_000))
    );
    assert_eq!(
        accept(
            &CandidateReport {
                p99_ns: 6 * MS,
                ..ok
            },
            &a
        ),
        Err(Rejected::Latency(6 * MS))
    );
    assert_eq!(
        accept(
            &CandidateReport {
                calibration_ok: false,
                ..ok
            },
            &a
        ),
        Err(Rejected::BadCalibration)
    );
}

#[test]
fn ece_and_brier_per_provider_are_reported() {
    let f = frame(
        1,
        &(1..=40).collect::<Vec<_>>(),
        &(41..=56).collect::<Vec<_>>(),
    );
    let truth = |k: u64| k <= 40;
    let t = table();
    for p in [encoder(1, 0), baseline().provider] {
        let r = p.evaluate(&f).unwrap();
        let preds: Vec<(u16, bool)> = r
            .verdicts
            .iter()
            .map(|v| (Calibration::Identity.apply(v.score_q16, &t), truth(v.key)))
            .collect();
        eprintln!(
            "provider {:?} v{}: ECE {} ppm, Brier {} ppm",
            p.id(),
            p.pinned_version().0,
            ece(&preds, 10),
            brier_ppm(&preds)
        );
    }
}

#[test]
fn shadow_execution_never_mutates_live_state() {
    let mut e = Engine::new(8, 64, 1 << 12, 0);
    e.config_add_market(MarketCfg {
        base: 0,
        quote: 1,
        window_lo: 100,
        window: 64,
        band_ticks: 0,
        maker_bps: 0,
        taker_bps: 0,
        open: true,
    });
    for a in 1..=2 {
        e.config_account(
            a,
            AccountLimits {
                max_order_qty: 100,
                max_notional: 1_000_000,
                max_open_orders: 10,
            },
        );
        e.config_credit(a, 0, 1_000);
        e.config_credit(a, 1, 100_000);
    }
    e.apply(
        &Request {
            trader_handle: 1,
            nonce: 0,
            market_id: 0,
            side: Side::Sell,
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: 110,
            qty: 5,
            client_ref: 1,
            expires_at_ns: u64::MAX,
        },
        ff_book::Verdict::Valid,
    );
    let root = e.state_root();
    let q = Request {
        trader_handle: 2,
        nonce: 0,
        market_id: 0,
        side: Side::Buy,
        order_type: OrderType::Ioc,
        kind: Kind::New,
        price_ticks: 120,
        qty: 3,
        client_ref: 1,
        expires_at_ns: u64::MAX,
    };
    let r = shadow_execute(&e, &[q]);
    assert_eq!(r[0].filled_qty, 3);
    assert_eq!(e.state_root(), root, "live state untouched");
    let mut store = CalibrationStore::default();
    store.append(1, 1, 50_000, r[0].filled_qty > 0);
    assert_ne!(store.head, [0; 32]);
}

#[test]
fn reclamation_waits_for_every_hot_thread_epoch() {
    let cell = ConfigCell::new(1u64);
    let a = cell.register();
    let b = cell.register();
    cell.activate(Arc::new(2), 0);
    cell.activate(Arc::new(3), 0); // value 1 retired at epoch 3
    assert_eq!(cell.retired_len(), 1);
    a.pass(cell.epoch());
    assert_eq!(cell.reclaim(10, 5), 0, "thread b has not passed the epoch");
    b.pass(cell.epoch() + 0);
    assert_eq!(cell.reclaim(3, 5), 0, "retention not elapsed");
    a.pass(cell.epoch() + 1);
    b.pass(cell.epoch() + 1);
    assert_eq!(cell.reclaim(10, 5), 1);
    assert!(cell.rollback(11));
    assert_eq!(**cell.load(), 2);
}

/// Gate: 1,000 model/config swaps under load. Hot threads read the active config and do the
/// three-lookup admit on every iteration; we compare the per-iteration latency distribution with
/// and without concurrent swaps. Readers must never block on a swap.
#[test]
fn thousand_swaps_under_load_no_hot_thread_stall() {
    #[derive(Clone)]
    struct IngressCfg {
        hard: u32,
        soft: u32,
        version: u32,
        _pad: [u64; 32],
    }
    let run = |swaps: u32| -> (u64, u64, u64, u64) {
        let table_ = Arc::new(VerdictTable::new(1 << 14, 8, 3));
        for k in 1..=5_000u64 {
            let _ = table_.write(
                &ff_ingress::VerdictWrite {
                    model_version: 1,
                    key: k,
                    snapshot_time_ns: 1_000,
                    ttl_ns: u64::MAX / 4,
                    score_q16: 0,
                    conf_q16: 0,
                    overlay: 0,
                    label: 0,
                    key_class: 0,
                    hysteresis: Hysteresis::Clear,
                },
                1_000,
            );
        }
        let cell = Arc::new(ConfigCell::new(IngressCfg {
            hard: 60_000,
            soft: 30_000,
            version: 0,
            _pad: [0; 32],
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let maxv = Arc::new(AtomicU64::new(0));
        let sup = Arc::new(Supervisor::default());
        let readers: Vec<_> = (0..2)
            .map(|t| {
                let (c, tb, st, mx, sp) = (
                    cell.clone(),
                    table_.clone(),
                    stop.clone(),
                    maxv.clone(),
                    sup.clone(),
                );
                std::thread::spawn(move || {
                    let mark = c.register();
                    let mut lat = Vec::with_capacity(2_000_000);
                    let mut i = t as u64;
                    while !st.load(Ordering::Relaxed) {
                        let a = Instant::now();
                        let cfg = c.load();
                        let d = admit(
                            0,
                            cfg.hard,
                            cfg.soft,
                            &tb,
                            &sp,
                            1 + i % 5_000,
                            1 + (i * 7) % 5_000,
                            2_000,
                        );
                        mark.pass(c.epoch());
                        std::hint::black_box((d, cfg.version));
                        lat.push(a.elapsed().as_nanos() as u64);
                        i += 1;
                    }
                    lat.sort_unstable();
                    let p = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)];
                    mx.fetch_max(*lat.last().unwrap(), Ordering::Relaxed);
                    (p(0.999), p(0.9999), lat.len() as u64)
                })
            })
            .collect();
        let start = Instant::now();
        for v in 1..=swaps {
            // Standby work (validation) happens here, off the hot path; then one atomic swap.
            let candidate = Arc::new(IngressCfg {
                hard: 60_000 + v % 7,
                soft: 30_000,
                version: v,
                _pad: [v as u64; 32],
            });
            cell.activate(candidate, start.elapsed().as_nanos() as u64);
            if v % 50 == 0 {
                cell.reclaim(start.elapsed().as_nanos() as u64, 0);
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        if swaps == 0 {
            std::thread::sleep(Duration::from_millis(300));
        }
        stop.store(true, Ordering::Relaxed);
        let res: Vec<(u64, u64, u64)> = readers.into_iter().map(|h| h.join().unwrap()).collect();
        let n: u64 = res.iter().map(|r| r.2).sum();
        (
            res.iter().map(|r| r.0).max().unwrap(),
            res.iter().map(|r| r.1).max().unwrap(),
            maxv.load(Ordering::Relaxed),
            n,
        )
    };
    let (b999, b9999, bmax, bn) = run(0);
    let (s999, s9999, smax, sn) = run(1_000);
    eprintln!("no swaps : {bn} reads, p99.9 {b999} ns, p99.99 {b9999} ns, max {bmax} ns");
    eprintln!("1000 swaps: {sn} reads, p99.9 {s999} ns, p99.99 {s9999} ns, max {smax} ns");
    // Swaps must not shift the tail: allow VM noise, but no lock-shaped tail.
    assert!(s999 <= b999 * 2 + 1_000, "p99.9 regressed under swaps");
}
