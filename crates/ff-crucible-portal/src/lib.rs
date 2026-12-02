//! Crucible portal API (Arch §6.7 submission service + developer sandbox; console view A.2).
//!
//! Transport-neutral: each call takes and returns plain values and JSON shaped like the console
//! types in `p5-frontend/lib/ff-types.ts` (`CredentialView`). An HTTP binding is a thin layer on
//! top and is not part of Phase 3.
//!
//! Disclosure rules enforced here:
//! * The sandbox runs PUBLIC segments only, with a full per-record breakdown.
//! * Hidden-segment results appear only as aggregate counts.
//! * Every JSON response passes [`redact`]: any key named like a `[TS]` parameter is removed.
//! * Wall-clock estimates are advisory and labeled so; they never enter a digest.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use ff_attestor::sig::{hex, payload_digest};
use ff_attestor::vault::SealedCorpus;
use ff_attestor::{issue, AttestationRequest, AttestorNode, AttestorSet, Issuance, IssueError};
use ff_crucible_harness::payload::AttestationPayload;
use ff_crucible_harness::{evaluate_with, run_fresh_with, Baseline, CriticalReason, Submission};
use ff_crucible_score::ScoringParams;
use ff_wasm_runtime::{admit_with, engine, module_hash, CostModel, HostInterface, Status};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const MAX_MODULE_BYTES: usize = 4 << 20;

/// Declared outputs schema for a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputsSchema {
    /// Crucible interface: `[label]` or `[label, conf_q16 BE]`.
    Classifier { has_prob_outputs: bool },
    /// Strategy interface: whole 32-byte order intents.
    Strategy,
}

impl OutputsSchema {
    fn iface(&self) -> HostInterface {
        match self {
            OutputsSchema::Classifier { .. } => HostInterface::CrucibleV1,
            OutputsSchema::Strategy => HostInterface::StrategyV1,
        }
    }
    fn prob(&self) -> bool {
        matches!(
            self,
            OutputsSchema::Classifier {
                has_prob_outputs: true
            }
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SubmitError {
    TooLarge(usize),
    BadSubmitterSignature,
    /// Import outside the interface, missing export, or does not compile.
    Rejected(String),
    UnknownModule,
}

#[derive(Clone)]
struct Submitted {
    wasm: Vec<u8>,
    schema: OutputsSchema,
    submitter: [u8; 32],
    submission_time: u64,
}

pub struct Portal {
    corpus: SealedCorpus,
    params: ScoringParams,
    baseline: Baseline,
    cost: CostModel,
    modules: BTreeMap<[u8; 32], Submitted>,
    credentials: BTreeMap<[u8; 32], (Issuance, AttestorSet)>,
    revoked: BTreeMap<[u8; 32], ()>,
    suspended: BTreeMap<[u8; 32], ()>,
}

/// Status labels as the console shows them.
fn status_label(expiry: u64, now: u64, revoked: bool, suspended: bool) -> &'static str {
    if revoked {
        "REVOKED"
    } else if suspended {
        "SUSPENDED"
    } else if expiry <= now {
        "EXPIRED"
    } else if expiry - now < 14 * 86_400 {
        "EXPIRING"
    } else {
        "ISSUED"
    }
}

impl Portal {
    pub fn new(
        corpus: SealedCorpus,
        params: ScoringParams,
        baseline: Baseline,
        cost: CostModel,
    ) -> Self {
        Self {
            corpus,
            params,
            baseline,
            cost,
            modules: BTreeMap::new(),
            credentials: BTreeMap::new(),
            revoked: BTreeMap::new(),
            suspended: BTreeMap::new(),
        }
    }

    /// Accepts a module. The submitter signs `module_hash` with their ed25519 key.
    pub fn submit(
        &mut self,
        wasm: Vec<u8>,
        schema: OutputsSchema,
        submitter: &VerifyingKey,
        sig: &[u8; 64],
        now: u64,
    ) -> Result<Value, SubmitError> {
        if wasm.len() > MAX_MODULE_BYTES {
            return Err(SubmitError::TooLarge(wasm.len()));
        }
        let h = module_hash(&wasm);
        submitter
            .verify(&h, &Signature::from_bytes(sig))
            .map_err(|_| SubmitError::BadSubmitterSignature)?;
        let e = engine().map_err(|e| SubmitError::Rejected(format!("{e:?}")))?;
        admit_with(&e, &wasm, self.cost, schema.iface())
            .map_err(|e| SubmitError::Rejected(format!("{e:?}")))?;
        self.modules.insert(
            h,
            Submitted {
                wasm,
                schema,
                submitter: submitter.to_bytes(),
                submission_time: now,
            },
        );
        Ok(redact(json!({
            "module_hash": hex(&h),
            "host_interface_id": hex(&schema.iface().id()),
            "cost_model_id": hex(&self.cost.id()),
            "submitter": hex(&submitter.to_bytes()),
            "submission_time": now,
        })))
    }

    /// Developer sandbox: public segments only, full breakdown.
    pub fn sandbox(&self, module: &[u8; 32]) -> Result<Value, SubmitError> {
        let s = self.modules.get(module).ok_or(SubmitError::UnknownModule)?;
        let public = self.corpus.public_view();
        let run = run_fresh_with(&s.wasm, &public, self.cost, s.schema.iface())
            .map_err(|e| SubmitError::Rejected(format!("{e:?}")))?;
        let ev = evaluate_with(
            Submission {
                wasm: &s.wasm,
                has_prob_outputs: s.schema.prob(),
                expiry: 0,
                submission_time: s.submission_time,
            },
            &public,
            &self.params,
            self.baseline,
            self.cost,
            s.schema.iface(),
        )
        .map_err(|e| SubmitError::Rejected(format!("{e:?}")))?;
        let records: Vec<Value> = run
            .outcomes
            .iter()
            .zip(&public.records)
            .map(|(o, r)| {
                json!({
                    "record_id": r.id,
                    "status": format!("{:?}", o.status),
                    "fuel": o.fuel_used.to_string(),
                    "pages": o.pages,
                    "output_len": o.output.len(),
                    "critical_record": r.critical,
                })
            })
            .collect();
        let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
        for o in &run.outcomes {
            *by_status.entry(format!("{:?}", o.status)).or_default() += 1;
        }
        Ok(redact(json!({
            "module_hash": hex(module),
            "corpus_version": public.version,
            "segments": public.segments.iter().map(|m| m.id).collect::<Vec<_>>(),
            "scope": "public segments only; not an attestation",
            "oim_q": ev.oim.0,
            "lec_q": ev.lec.0,
            "ece_ppm": ev.ece_ppm,
            "n_pass": ev.payload.n_pass,
            "n_total": ev.payload.n_total,
            "double_run_parity": ev.parity(),
            "critical": ev.critical.iter().map(critical_json).collect::<Vec<_>>(),
            "status_counts": by_status,
            "fuel_p99": ev.payload.fuel_p99.to_string(),
            "peak_pages": ev.payload.peak_pages,
            "records": records,
        })))
    }

    /// Runs the attestor network on the full corpus and returns the `CredentialView`.
    #[allow(clippy::too_many_arguments)]
    pub fn request_attestation(
        &mut self,
        module: &[u8; 32],
        nodes: &[AttestorNode],
        set: &AttestorSet,
        corpus_key: &[u8; 32],
        expiry: u64,
        now: u64,
    ) -> Result<Value, AttestationOutcome> {
        let s = self
            .modules
            .get(module)
            .ok_or(AttestationOutcome::UnknownModule)?
            .clone();
        let req = AttestationRequest {
            wasm: &s.wasm,
            corpus: &self.corpus,
            params: &self.params,
            baseline: self.baseline,
            cost: self.cost,
            iface: s.schema.iface(),
            has_prob_outputs: s.schema.prob(),
            expiry,
            submission_time: s.submission_time,
        };
        match issue(nodes, set, &req, corpus_key) {
            Ok(iss) => {
                self.credentials.insert(*module, (iss, set.clone()));
                Ok(self.credential_view(module, now).expect("just inserted"))
            }
            Err(IssueError::CriticalFailure(p)) => {
                Err(AttestationOutcome::CriticalFailure(redact(
                    json!({ "payload": payload_json(&p), "reason": "critical assertion failed; no credential" }),
                )))
            }
            Err(IssueError::Halted(f)) => Err(AttestationOutcome::Halted {
                disagreeing: f.disagreeing(),
                candidate_digest: hex(&f.candidate_digest),
            }),
            Err(e) => Err(AttestationOutcome::Error(format!("{e:?}"))),
        }
    }

    pub fn submitter_of(&self, module: &[u8; 32]) -> Option<String> {
        self.modules.get(module).map(|s| hex(&s.submitter))
    }

    pub fn mark_revoked(&mut self, module: &[u8; 32]) {
        self.revoked.insert(*module, ());
    }
    pub fn mark_suspended(&mut self, module: &[u8; 32]) {
        self.suspended.insert(*module, ());
    }

    /// `CredentialView` (console A.2). Hidden-segment results appear only as aggregate counts.
    pub fn credential_view(&self, module: &[u8; 32], now: u64) -> Option<Value> {
        let (iss, set) = self.credentials.get(module)?;
        let p = &iss.payload;
        let hidden_segments = self.corpus.hidden_count();
        // True when either efficiency ratio (baseline / module) hit the cap. The cap itself is
        // `[TS]`: only this boolean leaves the portal.
        let cap = self.params.r_max_q16 as u128;
        let clamped = |b: u64, e: u64| (b as u128) << 16 >= cap * (e.max(1) as u128);
        let r_max_clamped = clamped(self.baseline.fuel_p99, p.fuel_p99)
            || clamped(self.baseline.peak_pages as u64, p.peak_pages as u64);
        Some(redact(json!({
            "payload": payload_json(p),
            "digest": hex(&payload_digest(&iss.bytes)),
            "signatures": iss.sigs.iter().map(|(i, s)| json!({
                "attestor_id": hex(&set.members[*i as usize]),
                "sig": hex(s),
            })).collect::<Vec<_>>(),
            "threshold": { "t": set.t, "m": set.m() },
            "status": status_label(p.expiry, now, self.revoked.contains_key(module), self.suspended.contains_key(module)),
            "baseline": {
                "fuel_b": self.baseline.fuel_p99.to_string(),
                "pages_b": self.baseline.peak_pages,
                "r_max_clamped": r_max_clamped,
            },
            "hidden_segments": { "count": hidden_segments, "results": "aggregate only" },
            "determinism_label": "Deterministic for the WebAssembly tier under a fixed engine and configuration.",
        })))
    }
}

#[derive(Debug)]
pub enum AttestationOutcome {
    UnknownModule,
    CriticalFailure(Value),
    /// Attestors disagreed: issuance halted and a determinism/engine fault was filed.
    Halted {
        disagreeing: Vec<u8>,
        candidate_digest: String,
    },
    Error(String),
}

fn critical_json(c: &CriticalReason) -> Value {
    match c {
        CriticalReason::DoubleRunDivergence => json!({ "kind": "double_run_divergence" }),
        CriticalReason::Trap { record_id, status } => json!({
            "kind": "trap", "record_id": record_id,
            "status": format!("{:?}", status_of(*status)),
        }),
        CriticalReason::SchemaViolation { record_id } => {
            json!({ "kind": "schema_violation", "record_id": record_id })
        }
    }
}

fn status_of(s: u8) -> Status {
    match s {
        0 => Status::Ok,
        1 => Status::OutOfFuel,
        2 => Status::MemoryLimit,
        4 => Status::OutputOverflow,
        _ => Status::Trap,
    }
}

/// The TS `AttestationPayload` shape (64-bit values as decimal strings).
pub fn payload_json(p: &AttestationPayload) -> Value {
    json!({
        "module_hash": hex(&p.module_hash),
        "cost_model_id": hex(&p.cost_model_id),
        "host_interface_id": hex(&p.host_interface_id),
        "corpus_version": p.corpus_version,
        "corpus_root": hex(&p.corpus_root),
        "integrity_q": p.integrity_q,
        "efficiency_q": p.efficiency_q,
        "ece_q": p.ece_q,
        "n_pass": p.n_pass,
        "n_total": p.n_total,
        "critical_failed": p.critical_failed,
        "fuel_p99": p.fuel_p99.to_string(),
        "peak_pages": p.peak_pages,
        "flags": { "has_prob_outputs": p.has_prob_outputs, "execution_tier": "WASM_DETERMINISTIC" },
        "expiry": p.expiry,
        "submission_time": p.submission_time,
    })
}

/// Removes every object key named like a `[TS]` parameter, recursively.
pub fn redact(mut v: Value) -> Value {
    let keys = ff_sealed_config::key_names();
    fn walk(v: &mut Value, keys: &[String]) {
        match v {
            Value::Object(m) => {
                m.retain(|k, _| !keys.iter().any(|t| t == k));
                for x in m.values_mut() {
                    walk(x, keys);
                }
            }
            Value::Array(a) => {
                for x in a {
                    walk(x, keys);
                }
            }
            _ => {}
        }
    }
    walk(&mut v, &keys);
    v
}
