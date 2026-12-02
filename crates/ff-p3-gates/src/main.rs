//! Phase 3 gates (Arch §6.7, §11.1): metering overhead vs unmetered Wasm; mutation-suite
//! detection rate; false-suspension rate on production-like replay; attestor disagreement.
//!
//! Usage: `ff-p3-gates [scale]` (default 1). Prints one JSON object. Envelope margins and
//! scoring parameters come from the sealed store when `FF_SEALED_CONFIG` is set; otherwise the
//! run uses synthetic values and says so in the output. Wall-clock numbers are dev-VM figures,
//! not reference-hardware measurements.

use ff_attestor::sig::SoftHsm;
use ff_attestor::vault::seal;
use ff_attestor::AttestorNode;
use ff_crucible_harness::corpus::Corpus;
use ff_crucible_harness::reference::{REFERENCE_CLASSIFIER_WAT, REFERENCE_MM_WAT};
use ff_crucible_harness::strategy_corpus::{event, synthetic_strategy, SpreadMix, CORPUS_MIX};
use ff_crucible_harness::{evaluate_with, run_fresh_with, Baseline, Submission};
use ff_crucible_score::ScoringParams;
use ff_strategy::admission::{admit_module, Margins};
use ff_strategy::cache::{CachedCredential, CredentialCache, CredentialUpdate, Envelope};
use ff_wasm_runtime::{
    admit_with, engine, module_hash, CostModel, HostInterface, Invocation, Limits, RunResult,
    SplitMix64,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Instant;

// ff:synthetic-begin: fallback values used only when no sealed store is configured.
fn synthetic_params() -> ScoringParams {
    ScoringParams {
        ece_bins: 15,
        n_min: 500,
        ece_bound_c_q6: 500_000,
        w1_q16: 39321,
        w2_q16: 26215,
        r_max_q16: 3 << 15,
    }
}
const SYNTHETIC_MARGINS: Margins = Margins {
    mu_f_q16: 32_768,
    mu_m_q16: 32_768,
    violation_limit: 3,
    window: 100,
};
fn lab_secret(i: u8) -> [u8; 32] {
    Sha256::digest(format!("ff-synthetic-attestor-key/{i}")).into()
}
const LAB_CORPUS_KEY: [u8; 32] = [0x44; 32];
// ff:synthetic-end

fn config() -> (ScoringParams, Margins, &'static str) {
    match ff_sealed_config::SealedConfig::from_env() {
        Ok(c) => match ScoringParams::from_sealed(&c) {
            Ok(p) => (p, Margins::from_sealed(&c), "sealed"),
            Err(_) => (synthetic_params(), SYNTHETIC_MARGINS, "synthetic"),
        },
        Err(_) => (synthetic_params(), SYNTHETIC_MARGINS, "synthetic"),
    }
}

fn permille(num: u128, den: u128) -> u64 {
    if den == 0 {
        return 0;
    }
    (num * 1000 / den) as u64
}

fn median(mut v: Vec<u128>) -> u128 {
    v.sort_unstable();
    v[v.len() / 2]
}

// ---------------------------------------------------------------- 1. metering overhead

const BENCH_WAT: &str = r#"(module
  (memory (export "memory") 1)
  (func (export "process") (result i32)
    (local $i i32) (local $acc i64)
    (local.set $i (i32.const 0))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (i32.const 20000)))
      (local.set $acc (i64.add (i64.mul (local.get $acc) (i64.const 6364136223846793005))
                               (i64.load (i32.and (i32.shl (local.get $i) (i32.const 3)) (i32.const 65528)))))
      (i64.store (i32.and (i32.shl (local.get $i) (i32.const 3)) (i32.const 65528)) (local.get $acc))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (i32.wrap_i64 (local.get $acc))))"#;

fn metering(iters: usize) -> Value {
    let wasm = wat::parse_str(BENCH_WAT).expect("bench wat");
    // Metered: the production runtime path (fuel on, NaN canonicalization, limits).
    let e = engine().expect("engine");
    let a = admit_with(&e, &wasm, CostModel::V1, HostInterface::CrucibleV1).expect("admit");
    let mut live = a
        .instantiate(
            &[0; 32],
            Limits {
                fuel: CostModel::V1.record_fuel_budget,
                max_pages: 16,
            },
        )
        .expect("instantiate");
    let mut fuel = 0;
    let mut metered = Vec::with_capacity(iters);
    for i in 0..iters + 50 {
        let t = Instant::now();
        let o = live
            .invoke(&Invocation {
                record_id: i as u64,
                t0_ns: 0,
                input: &[],
            })
            .expect("invoke");
        if i >= 50 {
            metered.push(t.elapsed().as_nanos());
        }
        fuel = o.fuel_used;
    }
    // Unmetered: identical engine settings except fuel off.
    let mut c = wasmtime::Config::new();
    c.consume_fuel(false)
        .cranelift_nan_canonicalization(true)
        .wasm_relaxed_simd(false)
        .wasm_simd(false)
        .wasm_multi_memory(false)
        .cranelift_opt_level(wasmtime::OptLevel::Speed);
    let ue = wasmtime::Engine::new(&c).expect("engine");
    let m = wasmtime::Module::new(&ue, &wasm).expect("module");
    let mut store = wasmtime::Store::new(&ue, ());
    let inst = wasmtime::Instance::new(&mut store, &m, &[]).expect("instance");
    let f = inst
        .get_typed_func::<(), i32>(&mut store, "process")
        .expect("process");
    let mut unmetered = Vec::with_capacity(iters);
    for i in 0..iters + 50 {
        let t = Instant::now();
        let _ = f.call(&mut store, ()).expect("call");
        if i >= 50 {
            unmetered.push(t.elapsed().as_nanos());
        }
    }
    let (mm, um) = (median(metered), median(unmetered));
    json!({
        "workload": "20,000-iteration integer/memory loop, no host calls",
        "invocations": iters,
        "fuel_per_invocation": fuel,
        "metered_median_ns": mm as u64,
        "unmetered_median_ns": um as u64,
        "overhead_permille": permille(mm.saturating_sub(um), um),
        "note": "dev VM wall clock; reference-hardware (A13) measurement pending",
    })
}

// ---------------------------------------------------------------- 2. mutation suite

const OPS: &[(&str, &str)] = &[
    ("i64.add", "i64.sub"),
    ("i64.sub", "i64.add"),
    ("i64.mul", "i64.add"),
    ("i64.gt_u", "i64.ge_u"),
    ("i64.lt_s", "i64.le_s"),
    ("i64.eq ", "i64.ne "),
    ("i64.ne ", "i64.eq "),
    ("i32.ne ", "i32.eq "),
    ("i32.or ", "i32.and "),
    ("i32.and ", "i32.or "),
    ("i32.gt_u", "i32.ge_u"),
    ("i32.lt_u", "i32.le_u"),
    ("i64.rem_u", "i64.div_u"),
    ("i32.mul", "i32.add"),
    ("i32.add", "i32.sub"),
];

/// Every single-site mutant: each operator at each occurrence, and each integer constant ±1.
fn mutants(src: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (from, to) in OPS {
        for (pos, _) in src.match_indices(from) {
            let mut m = String::with_capacity(src.len());
            m.push_str(&src[..pos]);
            m.push_str(to);
            m.push_str(&src[pos + from.len()..]);
            out.push((format!("{from}->{to}@{pos}"), m));
        }
    }
    for ty in ["i32.const ", "i64.const "] {
        for (pos, _) in src.match_indices(ty) {
            let start = pos + ty.len();
            let end = src[start..]
                .find(|c: char| !(c.is_ascii_digit() || c == '-'))
                .map(|e| start + e)
                .unwrap_or(src.len());
            let Ok(v) = src[start..end].parse::<i64>() else {
                continue;
            };
            if v == i64::MIN {
                continue;
            }
            let mut m = String::with_capacity(src.len());
            m.push_str(&src[..start]);
            m.push_str(&(v + 1).to_string());
            m.push_str(&src[end..]);
            out.push((format!("{ty}{v}+1@{pos}"), m));
        }
    }
    out
}

fn observable(r: &RunResult) -> Vec<(u8, i32, Vec<u8>)> {
    r.outcomes
        .iter()
        .map(|o| (o.status as u8, o.ret, o.output.clone()))
        .collect()
}

fn mutation_suite(
    name: &str,
    src: &str,
    iface: HostInterface,
    corpus: &Corpus,
    wide: &Corpus,
) -> Value {
    let cost = CostModel::V1;
    let orig = wat::parse_str(src).expect("orig");
    let o_run = run_fresh_with(&orig, corpus, cost, iface).expect("orig run");
    let o_wide = run_fresh_with(&orig, wide, cost, iface).expect("orig wide");
    let (mut total, mut invalid, mut by_output, mut by_digest, mut equivalent) = (0, 0, 0, 0, 0);
    let mut survivors = Vec::new();
    for (id, m) in mutants(src) {
        let Ok(w) = wat::parse_str(&m) else {
            invalid += 1;
            continue;
        };
        let Ok(r) = run_fresh_with(&w, corpus, cost, iface) else {
            invalid += 1;
            continue;
        };
        total += 1;
        let out_diff = observable(&r) != observable(&o_run);
        if out_diff {
            by_output += 1;
        }
        if r.state_digest != o_run.state_digest {
            by_digest += 1;
        }
        if !out_diff {
            // Classify: does any input in a much wider replay tell them apart?
            let rw = run_fresh_with(&w, wide, cost, iface).expect("wide");
            if observable(&rw) == observable(&o_wide) {
                equivalent += 1;
            } else {
                survivors.push(id);
            }
        }
    }
    let non_equiv = total - equivalent;
    json!({
        "module": name,
        "mutants_valid": total,
        "mutants_invalid_wat": invalid,
        "detected_by_outputs": by_output,
        "detected_by_state_digest": by_digest,
        "likely_equivalent": equivalent,
        "output_detection_permille_of_non_equivalent": permille(by_output as u128, non_equiv as u128),
        "digest_detection_permille_of_all": permille(by_digest as u128, total as u128),
        "survivors": survivors,
        "credential_binding": "every mutant has a different module_hash, so no mutant is admitted under the original credential",
    })
}

// ---------------------------------------------------------------- 3. false suspensions

fn false_suspensions(params: &ScoringParams, margins: Margins, replays: u64, events: u64) -> Value {
    let cost = CostModel::V1;
    let wasm = wat::parse_str(REFERENCE_MM_WAT).expect("mm");
    let corpus = synthetic_strategy(1, 8, 2_500, 2, CORPUS_MIX);
    let ev = evaluate_with(
        Submission {
            wasm: &wasm,
            has_prob_outputs: false,
            expiry: 2_000_000_000,
            submission_time: 1,
        },
        &corpus,
        params,
        Baseline {
            fuel_p99: 2_000,
            peak_pages: 1,
        },
        cost,
        HostInterface::StrategyV1,
    )
    .expect("eval");
    let p = ev.payload;
    let cred = CachedCredential {
        module_hash: p.module_hash,
        cost_model_id: p.cost_model_id,
        host_interface_id: p.host_interface_id,
        envelope: Envelope {
            fuel_p99: p.fuel_p99,
            peak_pages: p.peak_pages,
        },
        expiry_s: p.expiry,
        payload_digest: [1; 32],
        revoked: false,
    };
    let mut cache = CredentialCache::new(3_600);
    cache.apply(&CredentialUpdate {
        l1_height: 1,
        l1_timestamp_s: 100,
        credentials: vec![cred],
    });
    let e = engine().expect("engine");
    // Production-like replay: heavier shock tail than the corpus, different generator seed.
    let mix = SpreadMix {
        tail_permille: 80,
        shock_max: 255,
    };
    let (mut suspended, mut violations, mut invocations) = (0u64, 0u64, 0u64);
    let mut limits = None;
    for r in 0..replays {
        let mut m = admit_module(
            &e,
            &wasm,
            &p.module_hash,
            &cache,
            cost,
            HostInterface::StrategyV1,
            margins,
            200,
            &[r as u8; 32],
            &[],
        )
        .expect("admit");
        limits = Some(m.limits);
        let seed: [u8; 32] = Sha256::digest(format!("ff-production-like-replay/{r}")).into();
        let mut rng = SplitMix64::seeded(&seed, 0);
        for i in 0..events {
            let (input, _, _) = event(&mut rng, mix);
            let out = m
                .invoke(&Invocation {
                    record_id: i,
                    t0_ns: i * 250_000,
                    input: &input,
                })
                .expect("invoke");
            invocations += 1;
            violations += out.violation as u64;
            if out.suspended_now {
                suspended += 1;
                break;
            }
        }
    }
    let l = limits.expect("ran");
    json!({
        "module": "reference_mm (honest)",
        "attested_fuel_p99": p.fuel_p99,
        "attested_peak_pages": p.peak_pages,
        "derived_fuel_budget": l.fuel,
        "derived_mem_cap_pages": l.max_pages,
        "replays": replays,
        "events_per_replay": events,
        "invocations": invocations,
        "envelope_violations": violations,
        "violation_ppm": (violations as u128 * 1_000_000 / invocations.max(1) as u128) as u64,
        "suspended_replays": suspended,
        "false_suspension_permille": permille(suspended as u128, replays as u128),
        "replay_mix": { "shock_tail_permille": mix.tail_permille, "corpus_shock_tail_permille": CORPUS_MIX.tail_permille },
    })
}

// ---------------------------------------------------------------- 4. attestor agreement

fn attestor_agreement(
    params: &ScoringParams,
    modules: &[(String, Vec<u8>, HostInterface)],
) -> Value {
    let nodes: Vec<AttestorNode> = (0..5)
        .map(|i| {
            AttestorNode::new(
                i,
                Box::new(SoftHsm::from_secret(&lab_secret(i)).expect("key")),
                LAB_CORPUS_KEY,
            )
        })
        .collect();
    let cls_corpus = seal(&Corpus::synthetic_segmented(9, 8, 250, 4), &LAB_CORPUS_KEY);
    let mm_corpus = seal(
        &synthetic_strategy(9, 8, 250, 4, CORPUS_MIX),
        &LAB_CORPUS_KEY,
    );
    let (mut comparisons, mut disagreements, mut evaluated) = (0u64, 0u64, 0u64);
    let mut detail = Vec::new();
    for (name, wasm, iface) in modules {
        let corpus = if *iface == HostInterface::StrategyV1 {
            &mm_corpus
        } else {
            &cls_corpus
        };
        let req = ff_attestor::AttestationRequest {
            wasm,
            corpus,
            params,
            baseline: Baseline {
                fuel_p99: 1_000,
                peak_pages: 2,
            },
            cost: CostModel::V1,
            iface: *iface,
            has_prob_outputs: *iface == HostInterface::CrucibleV1,
            expiry: 2_000_000_000,
            submission_time: 1_800_000_000,
        };
        let payloads: Vec<Option<Vec<u8>>> = std::thread::scope(|s| {
            let hs: Vec<_> = nodes
                .iter()
                .map(|n| s.spawn(|| n.evaluate(&req).ok().map(|e| e.payload.encode().to_vec())))
                .collect();
            hs.into_iter().map(|h| h.join().expect("node")).collect()
        });
        if payloads[0].is_none() {
            continue;
        }
        evaluated += 1;
        for p in &payloads[1..] {
            comparisons += 1;
            if p != &payloads[0] {
                disagreements += 1;
                detail.push(name.clone());
            }
        }
    }
    json!({
        "m": nodes.len(),
        "modules_evaluated": evaluated,
        "pairwise_comparisons": comparisons,
        "disagreements": disagreements,
        "disagreement_permille": permille(disagreements as u128, comparisons as u128),
        "disagreeing_modules": detail,
        "note": "in-process nodes with independent engines and corpus copies; cross-machine agreement is the CI parity matrix",
    })
}

fn main() {
    let scale: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let (params, margins, source) = config();
    let t = Instant::now();

    let metering = metering(2_000 * scale as usize);

    let cls_corpus = Corpus::synthetic(5, 2_000);
    let cls_wide = Corpus::synthetic(6, 20_000);
    let mm_corpus = synthetic_strategy(5, 4, 500, 2, CORPUS_MIX);
    let mm_wide = synthetic_strategy(
        6,
        8,
        2_500,
        2,
        SpreadMix {
            tail_permille: 300,
            shock_max: 1_000,
        },
    );
    let mut_cls = mutation_suite(
        "reference_classifier",
        REFERENCE_CLASSIFIER_WAT,
        HostInterface::CrucibleV1,
        &cls_corpus,
        &cls_wide,
    );
    let mut_mm = mutation_suite(
        "reference_mm",
        REFERENCE_MM_WAT,
        HostInterface::StrategyV1,
        &mm_corpus,
        &mm_wide,
    );

    let fs = false_suspensions(&params, margins, 20 * scale, 25_000);

    let mut modules: Vec<(String, Vec<u8>, HostInterface)> = vec![
        (
            "reference_classifier".into(),
            wat::parse_str(REFERENCE_CLASSIFIER_WAT).expect("c"),
            HostInterface::CrucibleV1,
        ),
        (
            "reference_mm".into(),
            wat::parse_str(REFERENCE_MM_WAT).expect("m"),
            HostInterface::StrategyV1,
        ),
    ];
    for (src, iface, tag) in [
        (REFERENCE_CLASSIFIER_WAT, HostInterface::CrucibleV1, "cls"),
        (REFERENCE_MM_WAT, HostInterface::StrategyV1, "mm"),
    ] {
        for (id, m) in mutants(src).into_iter().take(15) {
            if let Ok(w) = wat::parse_str(&m) {
                modules.push((format!("{tag}:{id}"), w, iface));
            }
        }
    }
    let agree = attestor_agreement(&params, &modules);

    let _ = module_hash; // re-exported for evidence tooling
    let out = json!({
        "host": { "arch": std::env::consts::ARCH, "os": std::env::consts::OS },
        "parameter_source": source,
        "scale": scale,
        "metering_overhead": metering,
        "mutation_suite": [mut_cls, mut_mm],
        "false_suspension": fs,
        "attestor_agreement": agree,
        "elapsed_s": t.elapsed().as_secs(),
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
