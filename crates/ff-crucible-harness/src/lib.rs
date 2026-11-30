//! The Crucible harness (Arch §6.7).
//!
//! For each submission: admit the module (import whitelist), run the corpus twice in two fresh
//! engines and instances, require bit-identical outcomes, fuel counts and `state_digest`, score
//! with fixed-point ECE/OIM/LEC, and build the canonical [`payload::AttestationPayload`].
//! Any divergence is a critical failure (OIM = 0) and is also reported as an engine fault.

pub mod corpus;
pub mod payload;
pub mod reference;

use corpus::{Corpus, CorpusRecord};
use ff_crucible_score::{ece_ppm, lec, oim, Prediction, ScoringParams};
use ff_types::ScoreQ;
use ff_wasm_runtime::{
    admit, engine, host_interface_id, module_hash, CostModel, Invocation, RunResult, RuntimeError,
    Status,
};
use payload::{AttestationPayload, ExecutionTier};

/// Reference baseline the efficiency score compares against (fuel p99 and peak pages).
#[derive(Clone, Copy, Debug)]
pub struct Baseline {
    pub fuel_p99: u64,
    pub peak_pages: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Submission<'a> {
    pub wasm: &'a [u8],
    pub has_prob_outputs: bool,
    pub expiry: u64,
    pub submission_time: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CriticalReason {
    DoubleRunDivergence,
    Trap { record_id: u64, status: u8 },
    SchemaViolation { record_id: u64 },
}

#[derive(Clone, Debug)]
pub struct Evaluation {
    pub digest_a: [u8; 32],
    pub digest_b: [u8; 32],
    pub critical: Vec<CriticalReason>,
    pub ece_ppm: u32,
    pub oim: ScoreQ,
    pub lec: ScoreQ,
    pub payload: AttestationPayload,
}

impl Evaluation {
    pub fn parity(&self) -> bool {
        self.digest_a == self.digest_b
    }
}

fn invocations(records: &[CorpusRecord]) -> Vec<Invocation<'_>> {
    records
        .iter()
        .map(|r| Invocation {
            record_id: r.id,
            t0_ns: r.t0_ns,
            input: &r.input,
        })
        .collect()
}

/// Runs once in a brand-new engine (no shared compiled code or caches between the two runs).
pub fn run_fresh(wasm: &[u8], corpus: &Corpus, cost: CostModel) -> Result<RunResult, RuntimeError> {
    let e = engine()?;
    admit(&e, wasm, cost)?.run(&corpus.seed, &invocations(&corpus.records))
}

/// Nearest-rank p99 (integer, deterministic).
pub fn p99(mut xs: Vec<u64>) -> u64 {
    if xs.is_empty() {
        return 0;
    }
    xs.sort_unstable();
    let rank = (xs.len() * 99).div_ceil(100);
    xs[rank.max(1) - 1]
}

/// Decodes `[label u8, conf_q16 u16 BE]` (prob outputs) or `[label u8]`.
fn decode_output(out: &[u8], prob: bool) -> Option<(u8, u32)> {
    match (prob, out.len()) {
        (true, 3) => Some((out[0], u16::from_be_bytes([out[1], out[2]]) as u32)),
        (false, 1) => Some((out[0], 0)),
        _ => None,
    }
}

pub fn evaluate(
    sub: Submission<'_>,
    corpus: &Corpus,
    params: &ScoringParams,
    base: Baseline,
    cost: CostModel,
) -> Result<Evaluation, RuntimeError> {
    let a = run_fresh(sub.wasm, corpus, cost)?;
    let b = run_fresh(sub.wasm, corpus, cost)?;
    let mut critical = Vec::new();
    if a != b {
        critical.push(CriticalReason::DoubleRunDivergence);
    }

    let mut n_pass = 0u32;
    let mut preds = Vec::new();
    for (o, r) in a.outcomes.iter().zip(&corpus.records) {
        if o.status != Status::Ok {
            critical.push(CriticalReason::Trap {
                record_id: r.id,
                status: o.status as u8,
            });
            continue;
        }
        match decode_output(&o.output, sub.has_prob_outputs) {
            None => {
                if r.critical {
                    critical.push(CriticalReason::SchemaViolation { record_id: r.id });
                }
            }
            Some((label, conf)) => {
                let correct = label == r.label;
                n_pass += correct as u32;
                if sub.has_prob_outputs {
                    preds.push(Prediction {
                        conf_q16: conf,
                        correct,
                    });
                }
            }
        }
    }
    let critical_failed = !critical.is_empty();
    let n_total = corpus.records.len() as u32;
    let ece = if sub.has_prob_outputs {
        ece_ppm(&preds, params)
    } else {
        0
    };
    let o = oim(n_pass as u64, n_total as u64, ece, critical_failed);
    let fuel_p99 = p99(a.outcomes.iter().map(|x| x.fuel_used).collect());
    let l = lec(
        base.fuel_p99,
        fuel_p99,
        base.peak_pages as u64,
        a.peak_pages as u64,
        params,
    );

    let payload = AttestationPayload {
        module_hash: module_hash(sub.wasm),
        cost_model_id: cost.id(),
        host_interface_id: host_interface_id(),
        corpus_version: corpus.version,
        corpus_root: corpus.root(),
        integrity_q: o.to_payload_hundredths(),
        efficiency_q: l.to_payload_hundredths(),
        ece_q: ece,
        n_pass,
        n_total,
        critical_failed,
        fuel_p99,
        peak_pages: a.peak_pages,
        has_prob_outputs: sub.has_prob_outputs,
        execution_tier: ExecutionTier::WasmDeterministic,
        expiry: sub.expiry,
        submission_time: sub.submission_time,
    }
    .normalized();
    Ok(Evaluation {
        digest_a: a.state_digest,
        digest_b: b.state_digest,
        critical,
        ece_ppm: ece,
        oim: o,
        lec: l,
        payload,
    })
}
