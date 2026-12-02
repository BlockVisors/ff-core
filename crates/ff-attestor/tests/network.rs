//! Attestor network: t-of-m issuance, halt on any disagreement, commit-reveal, and the golden
//! issuance file the registry contract tests replay (`contracts/test/golden/issuance.json`).

use ff_attestor::corpus_mgr::{CorpusManager, RevealError};
use ff_attestor::sig::{hex, payload_digest, SoftHsm};
use ff_attestor::vault::seal;
use ff_attestor::{
    issue, verify_threshold, AttestationRequest, AttestorNode, AttestorSet, Fault, IssueError,
    ThresholdError,
};
use ff_crucible_harness::corpus::{verify_segment_proof, Corpus, CorpusRecord};
use ff_crucible_harness::reference::reference_classifier_wasm;
use ff_crucible_harness::Baseline;
use ff_crucible_score::ScoringParams;
use ff_wasm_runtime::{CostModel, HostInterface};
use sha2::{Digest, Sha256};

// ff:synthetic-begin: synthetic scoring parameters and lab keys for tests, not production values.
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
const CORPUS_KEY: [u8; 32] = [0x5a; 32];
// ff:synthetic-end

const BASE: Baseline = Baseline {
    fuel_p99: 1_000,
    peak_pages: 2,
};
const SUBMITTED: u64 = 1_793_610_843;
const EXPIRY: u64 = SUBMITTED + 120 * 86_400;

fn nodes(m: u8) -> Vec<AttestorNode> {
    (0..m)
        .map(|i| {
            AttestorNode::new(
                i,
                Box::new(SoftHsm::from_secret(&lab_secret(i)).unwrap()),
                CORPUS_KEY,
            )
        })
        .collect()
}

fn set_of(ns: &[AttestorNode], t: u8) -> AttestorSet {
    AttestorSet {
        epoch: 1,
        t,
        members: ns.iter().map(|n| n.address()).collect(),
    }
}

fn corpus() -> Corpus {
    Corpus::synthetic_segmented(7, 8, 250, 4)
}

fn req<'a>(
    wasm: &'a [u8],
    sealed: &'a ff_attestor::vault::SealedCorpus,
    p: &'a ScoringParams,
) -> AttestationRequest<'a> {
    AttestationRequest {
        wasm,
        corpus: sealed,
        params: p,
        baseline: BASE,
        cost: CostModel::V1,
        iface: HostInterface::CrucibleV1,
        has_prob_outputs: true,
        expiry: EXPIRY,
        submission_time: SUBMITTED,
    }
}

#[test]
fn five_nodes_agree_and_issue_three_of_five() {
    let ns = nodes(5);
    let set = set_of(&ns, 3);
    let c = corpus();
    let sealed = seal(&c, &CORPUS_KEY);
    let wasm = reference_classifier_wasm();
    let p = params();
    let iss = issue(&ns, &set, &req(&wasm, &sealed, &p), &CORPUS_KEY).expect("issued");
    assert_eq!(iss.sigs.len(), 5, "every node signs the identical digest");
    assert_eq!(iss.payload.corpus_root, c.root());
    assert_eq!(iss.payload.corpus_version, 7);
    let sigs: Vec<[u8; 65]> = iss.sigs.iter().map(|x| x.1).collect();
    assert_eq!(verify_threshold(&iss.bytes, &sigs, &set), Ok(5));
    assert_eq!(verify_threshold(&iss.bytes, &sigs[..3], &set), Ok(3));
    assert_eq!(
        verify_threshold(&iss.bytes, &sigs[..2], &set),
        Err(ThresholdError::BelowThreshold { got: 2, t: 3 })
    );
    let dup = vec![sigs[0], sigs[0], sigs[1]];
    assert!(matches!(
        verify_threshold(&iss.bytes, &dup, &set),
        Err(ThresholdError::DuplicateAttestor(_))
    ));
    // One flipped payload byte: signatures recover to strangers.
    let mut bad = iss.bytes;
    bad[150] ^= 1;
    assert!(matches!(
        verify_threshold(&bad, &sigs, &set),
        Err(ThresholdError::UnknownAttestor(_))
    ));
}

#[test]
fn any_disagreement_halts_issuance_and_files_a_fault() {
    let c = corpus();
    let sealed = seal(&c, &CORPUS_KEY);
    let wasm = reference_classifier_wasm();
    let p = params();
    for fault in [Fault::CostModelDrift, Fault::CorruptCorpus] {
        let mut ns = nodes(5);
        ns[2].fault = fault;
        let set = set_of(&ns, 3);
        match issue(&ns, &set, &req(&wasm, &sealed, &p), &CORPUS_KEY) {
            Err(IssueError::Halted(f)) => assert_eq!(f.disagreeing(), vec![2], "{fault:?}"),
            other => panic!("{fault:?}: expected halt, got {other:?}"),
        }
    }
}

#[test]
fn critical_failure_gets_no_credential() {
    let w = wat::parse_str(
        r#"(module (memory (export "memory") 1) (func (export "process") (result i32) unreachable))"#,
    )
    .unwrap();
    let ns = nodes(5);
    let set = set_of(&ns, 3);
    let sealed = seal(&corpus(), &CORPUS_KEY);
    let p = params();
    assert!(matches!(
        issue(&ns, &set, &req(&w, &sealed, &p), &CORPUS_KEY),
        Err(IssueError::CriticalFailure(pl)) if pl.integrity_q == 0
    ));
}

fn fresh_records(id: u32, len: u32) -> Vec<CorpusRecord> {
    let src = Corpus::synthetic(1000 + id, len as u64);
    src.records
        .into_iter()
        .map(|mut r| {
            r.id += 1_000_000 * id as u64;
            r
        })
        .collect()
}

#[test]
fn commit_rotate_reveal() {
    let mut mgr = CorpusManager::default();
    let v7 = corpus();
    let cm = mgr.commit(v7.clone(), SUBMITTED + 30 * 86_400);
    assert_eq!(cm.root, v7.root());
    let v8 = mgr.rotate(7, 400, fresh_records).unwrap();
    assert_eq!(v8.version, 8);
    let retired = mgr.retired(7).to_vec();
    // 6 hidden segments, 40% → 2 rotated.
    assert_eq!(retired.len(), 2);
    assert_ne!(v8.root(), v7.root());
    assert_eq!(v8.public_view().records, v7.public_view().records);
    mgr.commit(v8, SUBMITTED + 60 * 86_400);

    mgr.note_credential(7, EXPIRY);
    assert_eq!(
        mgr.reveal(7, &retired, EXPIRY - 1),
        Err(RevealError::TooEarly { not_before: EXPIRY })
    );
    let live_hidden = v7
        .segments
        .iter()
        .find(|m| m.hidden && !retired.contains(&m.id))
        .unwrap()
        .id;
    assert_eq!(
        mgr.reveal(7, &[live_hidden], EXPIRY),
        Err(RevealError::NotRetired(live_hidden))
    );
    let b = mgr.reveal(7, &retired, EXPIRY).unwrap();
    for (leaf, proof) in b.leaves.iter().zip(&b.proofs) {
        assert!(verify_segment_proof(*leaf, proof, cm.root));
    }
}

/// Writes (FF_WRITE_GOLDEN=1) or checks the file the Hardhat registry tests replay.
#[test]
fn golden_issuance_for_registry_tests() {
    let ns = nodes(5);
    let set = set_of(&ns, 3);
    let c = corpus();
    let sealed = seal(&c, &CORPUS_KEY);
    let wasm = reference_classifier_wasm();
    let p = params();
    let iss = issue(&ns, &set, &req(&wasm, &sealed, &p), &CORPUS_KEY).unwrap();

    let mut mgr = CorpusManager::default();
    mgr.commit(c.clone(), SUBMITTED + 30 * 86_400);
    mgr.rotate(7, 400, fresh_records).unwrap();
    mgr.note_credential(7, EXPIRY);
    let reveal = mgr.reveal(7, mgr.retired(7), EXPIRY).unwrap();

    let pl = &iss.payload;
    let j = serde_json::json!({
        "_comment": "Generated by crates/ff-attestor/tests/network.rs (FF_WRITE_GOLDEN=1). Synthetic lab keys and data only.",
        "t": set.t,
        "attestors": set.members.iter().map(|a| hex(a)).collect::<Vec<_>>(),
        "payload": hex(&iss.bytes),
        "payload_digest": hex(&payload_digest(&iss.bytes)),
        "sigs": iss.sigs.iter().map(|(_, s)| hex(s)).collect::<Vec<_>>(),
        "fields": {
            "module_hash": hex(&pl.module_hash),
            "cost_model_id": hex(&pl.cost_model_id),
            "host_interface_id": hex(&pl.host_interface_id),
            "corpus_version": pl.corpus_version,
            "corpus_root": hex(&pl.corpus_root),
            "integrity_q": pl.integrity_q,
            "efficiency_q": pl.efficiency_q,
            "ece_q": pl.ece_q,
            "fuel_p99": pl.fuel_p99.to_string(),
            "peak_pages": pl.peak_pages,
            "expiry": pl.expiry.to_string(),
            "submission_time": pl.submission_time.to_string(),
        },
        "corpus": {
            "version": 7,
            "root": hex(&c.root()),
            "reveal_not_before": (SUBMITTED + 30 * 86_400).to_string(),
        },
        "reveal": reveal.to_json(),
    });
    let text = serde_json::to_string_pretty(&j).unwrap() + "\n";
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/test/golden/issuance.json"
    );
    if std::env::var_os("FF_WRITE_GOLDEN").is_some() {
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, &text).unwrap();
    }
    let on_disk =
        std::fs::read_to_string(path).expect("golden file present (run with FF_WRITE_GOLDEN=1)");
    assert_eq!(
        on_disk, text,
        "golden issuance drifted from the Rust attestor"
    );
}
