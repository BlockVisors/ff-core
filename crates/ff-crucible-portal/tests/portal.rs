//! Portal API: submission checks, public-only sandbox, CredentialView shape, redaction, halts.

use ed25519_dalek::{Signer, SigningKey};
use ff_attestor::sig::SoftHsm;
use ff_attestor::vault::seal;
use ff_attestor::{AttestorNode, AttestorSet, Fault};
use ff_crucible_harness::reference::{reference_classifier_wasm, reference_mm_wasm};
use ff_crucible_harness::strategy_corpus::{synthetic_strategy, CORPUS_MIX};
use ff_crucible_harness::Baseline;
use ff_crucible_portal::{redact, AttestationOutcome, OutputsSchema, Portal, SubmitError};
use ff_crucible_score::ScoringParams;
use ff_wasm_runtime::{module_hash, CostModel};
use serde_json::json;
use sha2::{Digest, Sha256};

// ff:synthetic-begin: synthetic scoring parameters and lab keys for tests only.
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
fn lab_secret(i: u8) -> [u8; 32] {
    Sha256::digest(format!("ff-synthetic-attestor-key/{i}")).into()
}
const KEY: [u8; 32] = [0x33; 32];
// ff:synthetic-end

const NOW: u64 = 1_793_610_843;

fn nodes() -> (Vec<AttestorNode>, AttestorSet) {
    let ns: Vec<AttestorNode> = (0..5)
        .map(|i| {
            AttestorNode::new(
                i,
                Box::new(SoftHsm::from_secret(&lab_secret(i)).unwrap()),
                KEY,
            )
        })
        .collect();
    let set = AttestorSet {
        epoch: 1,
        t: 3,
        members: ns.iter().map(|n| n.address()).collect(),
    };
    (ns, set)
}

fn portal() -> Portal {
    let corpus = synthetic_strategy(2, 6, 300, 3, CORPUS_MIX);
    Portal::new(
        seal(&corpus, &KEY),
        params(),
        Baseline {
            fuel_p99: 2_000,
            peak_pages: 1,
        },
        CostModel::V1,
    )
}

#[test]
fn submission_is_signed_and_checked_against_the_interface() {
    let mut p = portal();
    let dev = SigningKey::from_bytes(&[4; 32]);
    let mm = reference_mm_wasm();
    let h = module_hash(&mm);
    let bad_sig = [0u8; 64];
    assert_eq!(
        p.submit(
            mm.clone(),
            OutputsSchema::Strategy,
            &dev.verifying_key(),
            &bad_sig,
            NOW
        ),
        Err(SubmitError::BadSubmitterSignature)
    );
    // A strategy module declared as a classifier fails the import whitelist.
    let sig = dev.sign(&h).to_bytes();
    assert!(matches!(
        p.submit(
            mm.clone(),
            OutputsSchema::Classifier {
                has_prob_outputs: false
            },
            &dev.verifying_key(),
            &sig,
            NOW
        ),
        Err(SubmitError::Rejected(_))
    ));
    let r = p
        .submit(mm, OutputsSchema::Strategy, &dev.verifying_key(), &sig, NOW)
        .unwrap();
    assert_eq!(r["module_hash"], ff_attestor::sig::hex(&h));
    assert!(p.submitter_of(&h).is_some());
}

#[test]
fn sandbox_uses_public_segments_only() {
    let mut p = portal();
    let dev = SigningKey::from_bytes(&[4; 32]);
    let mm = reference_mm_wasm();
    let h = module_hash(&mm);
    p.submit(
        mm,
        OutputsSchema::Strategy,
        &dev.verifying_key(),
        &dev.sign(&h).to_bytes(),
        NOW,
    )
    .unwrap();
    let r = p.sandbox(&h).unwrap();
    assert_eq!(r["segments"], json!([0, 3]), "only public segments");
    assert_eq!(r["n_total"], 600);
    assert_eq!(r["records"].as_array().unwrap().len(), 600);
    assert_eq!(r["double_run_parity"], true);
    assert!(r["critical"].as_array().unwrap().is_empty());
}

#[test]
fn attestation_returns_a_credential_view_in_the_console_shape() {
    let mut p = portal();
    let dev = SigningKey::from_bytes(&[4; 32]);
    let mm = reference_mm_wasm();
    let h = module_hash(&mm);
    p.submit(
        mm,
        OutputsSchema::Strategy,
        &dev.verifying_key(),
        &dev.sign(&h).to_bytes(),
        NOW,
    )
    .unwrap();
    let (ns, set) = nodes();
    let v = p
        .request_attestation(&h, &ns, &set, &KEY, NOW + 90 * 86_400, NOW)
        .unwrap();
    for k in [
        "payload",
        "digest",
        "signatures",
        "threshold",
        "status",
        "baseline",
    ] {
        assert!(v.get(k).is_some(), "missing {k}");
    }
    assert_eq!(v["status"], "ISSUED");
    assert_eq!(v["threshold"], json!({ "t": 3, "m": 5 }));
    assert_eq!(v["signatures"].as_array().unwrap().len(), 5);
    assert_eq!(
        v["payload"]["flags"]["execution_tier"],
        "WASM_DETERMINISTIC"
    );
    assert!(
        v["payload"]["fuel_p99"].is_string(),
        "64-bit values travel as strings"
    );
    assert_eq!(v["hidden_segments"]["count"], 4);
    let text = v.to_string();
    for k in ff_sealed_config::key_names() {
        assert!(!text.contains(&format!("\"{k}\"")), "{k} leaked");
    }
    // Status transitions.
    assert_eq!(
        p.credential_view(&h, NOW + 80 * 86_400).unwrap()["status"],
        "EXPIRING"
    );
    assert_eq!(
        p.credential_view(&h, NOW + 90 * 86_400).unwrap()["status"],
        "EXPIRED"
    );
    p.mark_suspended(&h);
    assert_eq!(p.credential_view(&h, NOW).unwrap()["status"], "SUSPENDED");
    p.mark_revoked(&h);
    assert_eq!(p.credential_view(&h, NOW).unwrap()["status"], "REVOKED");
}

#[test]
fn disagreement_halts_and_critical_failures_get_no_credential() {
    let mut p = portal();
    let dev = SigningKey::from_bytes(&[4; 32]);
    let mm = reference_mm_wasm();
    let h = module_hash(&mm);
    p.submit(
        mm,
        OutputsSchema::Strategy,
        &dev.verifying_key(),
        &dev.sign(&h).to_bytes(),
        NOW,
    )
    .unwrap();
    let (mut ns, set) = nodes();
    ns[4].fault = Fault::CostModelDrift;
    match p.request_attestation(&h, &ns, &set, &KEY, NOW + 90 * 86_400, NOW) {
        Err(AttestationOutcome::Halted { disagreeing, .. }) => assert_eq!(disagreeing, vec![4]),
        other => panic!("{other:?}"),
    }
    assert!(p.credential_view(&h, NOW).is_none());

    // The classifier fails every strategy record's schema (wrong interface output): critical.
    let cls = reference_classifier_wasm();
    let hc = module_hash(&cls);
    let mut p2 = Portal::new(
        seal(
            &ff_crucible_harness::corpus::Corpus::synthetic_segmented(3, 4, 100, 2),
            &KEY,
        ),
        params(),
        Baseline {
            fuel_p99: 1_000,
            peak_pages: 2,
        },
        CostModel::V1,
    );
    let trap = wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "process") (result i32) unreachable))"#).unwrap();
    let ht = module_hash(&trap);
    p2.submit(
        trap,
        OutputsSchema::Classifier {
            has_prob_outputs: false,
        },
        &dev.verifying_key(),
        &dev.sign(&ht).to_bytes(),
        NOW,
    )
    .unwrap();
    let (ns, set) = nodes();
    assert!(matches!(
        p2.request_attestation(&ht, &ns, &set, &KEY, NOW + 90 * 86_400, NOW),
        Err(AttestationOutcome::CriticalFailure(_))
    ));
    p2.submit(
        cls,
        OutputsSchema::Classifier {
            has_prob_outputs: true,
        },
        &dev.verifying_key(),
        &dev.sign(&hc).to_bytes(),
        NOW,
    )
    .unwrap();
    assert!(p2
        .request_attestation(&hc, &ns, &set, &KEY, NOW + 90 * 86_400, NOW)
        .is_ok());
}

#[test]
fn redact_removes_ts_named_keys_anywhere() {
    let names = ff_sealed_config::key_names();
    let k = names[0].clone();
    let v = json!({ "a": 1, k.clone(): 2, "nested": [ { k.clone(): 3, "b": 4 } ] });
    let r = redact(v);
    assert!(!r.to_string().contains(&k));
    assert_eq!(r["nested"][0]["b"], 4);
}
