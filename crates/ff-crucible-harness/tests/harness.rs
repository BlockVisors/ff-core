use ff_crucible_harness::{
    corpus::Corpus, evaluate, p99, reference::reference_classifier_wasm, Baseline, CriticalReason,
    Submission,
};
use ff_crucible_score::ScoringParams;
use ff_wasm_runtime::CostModel;

// ff:synthetic-begin: synthetic scoring parameters for tests, not production values.
fn params() -> ScoringParams {
    ScoringParams {
        ece_bins: 15,
        n_min: 500,
        ece_bound_c_q6: 500_000,
        w1_q16: 39321,
        w2_q16: 26215,
        r_max_q16: 3 << 15,
    } // ff:allow-synthetic
}
// ff:synthetic-end
const BASE: Baseline = Baseline {
    fuel_p99: 1_000,
    peak_pages: 2,
};
fn sub(wasm: &[u8]) -> Submission<'_> {
    Submission {
        wasm,
        has_prob_outputs: true,
        expiry: 1_803_686_400,
        submission_time: 1_793_610_843,
    }
}

#[test]
fn reference_module_passes_with_parity_and_sane_scores() {
    let corpus = Corpus::synthetic(1, 2_000);
    let wasm = reference_classifier_wasm();
    let ev = evaluate(sub(&wasm), &corpus, &params(), BASE, CostModel::V1).unwrap();
    assert!(ev.parity());
    assert!(ev.critical.is_empty(), "{:?}", ev.critical);
    // The noisy reference classifier is right most of the time but not always.
    assert!(
        ev.payload.n_pass > 1_700 && ev.payload.n_pass < 2_000,
        "n_pass {}",
        ev.payload.n_pass
    );
    assert!(ev.oim.0 > 0 && ev.oim.0 <= 1_000_000);
    assert_eq!(ev.payload.integrity_q, ev.oim.0 / 100);
    assert_eq!(ev.payload.encode().len(), 183);
}

#[test]
fn evaluation_is_reproducible_end_to_end() {
    let corpus = Corpus::synthetic(1, 500);
    let wasm = reference_classifier_wasm();
    let a = evaluate(sub(&wasm), &corpus, &params(), BASE, CostModel::V1).unwrap();
    let b = evaluate(sub(&wasm), &corpus, &params(), BASE, CostModel::V1).unwrap();
    assert_eq!(a.payload.encode(), b.payload.encode());
    assert_eq!(a.digest_a, b.digest_b);
}

#[test]
fn trap_on_any_record_is_critical_and_zeroes_oim() {
    // Traps (unreachable) when byte 0 == 0; the synthetic corpus contains such records.
    let w = wat::parse_str(
        r#"(module
      (import "ff" "input_len" (func $len (result i32)))
      (import "ff" "read_input" (func $read (param i32 i32) (result i32)))
      (import "ff" "emit" (func $emit (param i32 i32)))
      (memory (export "memory") 1)
      (func (export "process") (result i32)
        (drop (call $read (i32.const 0) (call $len)))
        (if (i32.eqz (i32.load8_u (i32.const 0))) (then unreachable))
        (i32.store8 (i32.const 100) (i32.gt_u (i32.load8_u (i32.const 0)) (i32.const 127)))
        (i32.store16 (i32.const 101) (i32.const 0x00ff))
        (call $emit (i32.const 100) (i32.const 3))
        (i32.const 0)))"#,
    )
    .unwrap();
    let corpus = Corpus::synthetic(1, 2_000);
    assert!(corpus.records.iter().any(|r| r.input[0] == 0));
    let ev = evaluate(sub(&w), &corpus, &params(), BASE, CostModel::V1).unwrap();
    assert!(ev
        .critical
        .iter()
        .any(|c| matches!(c, CriticalReason::Trap { .. })));
    assert_eq!(ev.payload.integrity_q, 0);
    assert!(ev.payload.critical_failed);
}

#[test]
fn schema_violation_on_critical_record_fails() {
    // Emits 2 bytes instead of 3.
    let w = wat::parse_str(r#"(module (import "ff" "emit" (func $emit (param i32 i32)))
      (memory (export "memory") 1)
      (func (export "process") (result i32) (call $emit (i32.const 0) (i32.const 2)) (i32.const 0)))"#).unwrap();
    let ev = evaluate(
        sub(&w),
        &Corpus::synthetic(1, 30),
        &params(),
        BASE,
        CostModel::V1,
    )
    .unwrap();
    assert!(ev
        .critical
        .contains(&CriticalReason::SchemaViolation { record_id: 0 }));
    assert_eq!(ev.payload.integrity_q, 0);
}

#[test]
fn corpus_root_binds_every_record() {
    let mut c = Corpus::synthetic(1, 100);
    let r0 = c.root();
    c.records[57].label ^= 1;
    assert_ne!(r0, c.root());
}

#[test]
fn p99_nearest_rank() {
    assert_eq!(p99((1..=100).collect()), 99);
    assert_eq!(p99((1..=1000).collect()), 990);
    assert_eq!(p99(vec![5]), 5);
    assert_eq!(p99(vec![]), 0);
}
