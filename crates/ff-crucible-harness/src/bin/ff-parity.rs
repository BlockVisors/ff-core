//! Phase 0 gate tool: cross-machine digest parity (Arch §6.7, §11.1).
//!
//! Run this on every `rig-0` machine (Intel, AMD, ARM64; two OS builds). It prints one JSON
//! object. `scripts/parity-compare.py` diffs the files: every field under "digests" must be
//! identical everywhere. Host info is reported but excluded from the comparison.
//!
//! The workload is public: a synthetic corpus and a reference module, plus (Phase 3) the reference
//! market-making module on a synthetic strategy corpus under the strategy host interface. No
//! `[TS]` values.

use ff_crucible_harness::{
    corpus::Corpus,
    payload::to_hex,
    reference::{reference_classifier_wasm, reference_mm_wasm},
    run_fresh, run_fresh_with,
    strategy_corpus::{synthetic_strategy, CORPUS_MIX},
};
use ff_wasm_runtime::{host_interface_id, module_hash, CostModel, HostInterface, WASMTIME_VERSION};

fn main() {
    let n: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let corpus = Corpus::synthetic(1, n);
    let wasm = reference_classifier_wasm();
    let cost = CostModel::V1;
    let a = run_fresh(&wasm, &corpus, cost).expect("run a");
    let b = run_fresh(&wasm, &corpus, cost).expect("run b");
    let total_fuel: u64 = a.outcomes.iter().map(|o| o.fuel_used).sum();
    let s_corpus = synthetic_strategy(1, 8, (n / 8).max(1) as u32, 2, CORPUS_MIX);
    let mm = reference_mm_wasm();
    let sa = run_fresh_with(&mm, &s_corpus, cost, HostInterface::StrategyV1).expect("strategy a");
    let sb = run_fresh_with(&mm, &s_corpus, cost, HostInterface::StrategyV1).expect("strategy b");
    let s_fuel: u64 = sa.outcomes.iter().map(|o| o.fuel_used).sum();
    let parity = a.state_digest == b.state_digest && sa.state_digest == sb.state_digest;
    println!("{{");
    println!(
        "  \"host\": {{\"arch\": \"{}\", \"os\": \"{}\", \"family\": \"{}\"}},",
        std::env::consts::ARCH,
        std::env::consts::OS,
        std::env::consts::FAMILY
    );
    println!("  \"digests\": {{");
    println!("    \"wasmtime\": \"{WASMTIME_VERSION}\",");
    println!("    \"records\": {n},");
    println!("    \"module_hash\": \"{}\",", to_hex(&module_hash(&wasm)));
    println!("    \"cost_model_id\": \"{}\",", to_hex(&cost.id()));
    println!(
        "    \"host_interface_id\": \"{}\",",
        to_hex(&host_interface_id())
    );
    println!("    \"corpus_root\": \"{}\",", to_hex(&corpus.root()));
    println!("    \"total_fuel\": {total_fuel},");
    println!("    \"state_digest\": \"{}\",", to_hex(&a.state_digest));
    println!(
        "    \"strategy_module_hash\": \"{}\",",
        to_hex(&module_hash(&mm))
    );
    println!(
        "    \"strategy_host_interface_id\": \"{}\",",
        to_hex(&HostInterface::StrategyV1.id())
    );
    println!(
        "    \"strategy_corpus_root\": \"{}\",",
        to_hex(&s_corpus.root())
    );
    println!("    \"strategy_total_fuel\": {s_fuel},");
    println!(
        "    \"strategy_state_digest\": \"{}\"",
        to_hex(&sa.state_digest)
    );
    println!("  }},");
    println!("  \"local_double_run_parity\": {parity}");
    println!("}}");
    if !parity {
        std::process::exit(1);
    }
}
