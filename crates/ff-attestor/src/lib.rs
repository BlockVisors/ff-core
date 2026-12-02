//! The Crucible attestation network (Arch §6.7, Family 6).
//!
//! * m independently operated attestor nodes (default m = 5, t = 3). Each opens the sealed
//!   corpus on its own host, runs the full harness itself (double run, fresh engines), encodes the
//!   canonical payload and signs ONLY if its bytes equal the candidate payload bit-for-bit.
//! * Any disagreement halts issuance and files a determinism/engine fault, even if t nodes agree.
//! * Signatures: EIP-191 over keccak256(payload), secp256k1 ([`sig`]), verified by the registry.
//!
//! Nodes are independent in code: each has its own engine, its own corpus copy and its own key.
//! The lab network runs them on threads; production runs them on separate machines and HSMs.

pub mod corpus_mgr;
pub mod sig;
pub mod vault;

use ff_crucible_harness::payload::{AttestationPayload, PAYLOAD_LEN};
use ff_crucible_harness::{evaluate_with, Baseline, Evaluation, Submission};
use ff_crucible_score::ScoringParams;
use ff_wasm_runtime::{CostModel, HostInterface, RuntimeError};
use sig::{eip191_digest, payload_digest, recover, Address, AttestorKey};
use std::collections::BTreeSet;
use vault::{SealedCorpus, VaultError};

/// What every attestor evaluates. Identical on all nodes.
#[derive(Clone)]
pub struct AttestationRequest<'a> {
    pub wasm: &'a [u8],
    pub corpus: &'a SealedCorpus,
    pub params: &'a ScoringParams,
    pub baseline: Baseline,
    pub cost: CostModel,
    pub iface: HostInterface,
    pub has_prob_outputs: bool,
    pub expiry: u64,
    pub submission_time: u64,
}

/// Lab-only fault injection, to exercise the halt path. Never constructed in production code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Fault {
    #[default]
    None,
    /// The node runs with a different cost model (an unpinned engine setting).
    CostModelDrift,
    /// The node's corpus copy has one record altered (it fails the root check and refuses).
    CorruptCorpus,
}

pub struct AttestorNode {
    pub index: u8,
    key: Box<dyn AttestorKey>,
    corpus_key: [u8; 32],
    pub fault: Fault,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeVerdict {
    Signed {
        signer: Address,
        sig: [u8; 65],
    },
    /// Own payload differs from the candidate. Carries the node's own digest for the fault file.
    Refused {
        own_digest: [u8; 32],
        reason: String,
    },
    /// Could not evaluate (corpus would not open, module would not admit).
    Error(String),
}

impl AttestorNode {
    pub fn new(index: u8, key: Box<dyn AttestorKey>, corpus_key: [u8; 32]) -> Self {
        Self {
            index,
            key,
            corpus_key,
            fault: Fault::None,
        }
    }

    pub fn address(&self) -> Address {
        self.key.address()
    }

    /// Runs the full evaluation locally and returns the payload this node would sign.
    pub fn evaluate(&self, req: &AttestationRequest<'_>) -> Result<Evaluation, String> {
        let mut sealed = req.corpus.clone();
        if self.fault == Fault::CorruptCorpus {
            if let Some((_, vault::SegmentBody::Clear(r))) = sealed
                .segments
                .iter_mut()
                .find(|(_, b)| matches!(b, vault::SegmentBody::Clear(_)))
            {
                r[0].input[0] ^= 0x80;
            }
        }
        let corpus = sealed
            .open(&self.corpus_key)
            .map_err(|e: VaultError| format!("{e:?}"))?;
        let mut cost = req.cost;
        if self.fault == Fault::CostModelDrift {
            cost.fuel_per_virtual_ns += 1;
        }
        evaluate_with(
            Submission {
                wasm: req.wasm,
                has_prob_outputs: req.has_prob_outputs,
                expiry: req.expiry,
                submission_time: req.submission_time,
            },
            &corpus,
            req.params,
            req.baseline,
            cost,
            req.iface,
        )
        .map_err(|e: RuntimeError| format!("{e:?}"))
    }

    /// Signs only if this node's own payload bytes equal `candidate` bit-for-bit.
    pub fn attest(
        &self,
        req: &AttestationRequest<'_>,
        candidate: &[u8; PAYLOAD_LEN],
    ) -> NodeVerdict {
        let ev = match self.evaluate(req) {
            Ok(e) => e,
            Err(e) => return NodeVerdict::Error(e),
        };
        if !ev.parity() {
            return NodeVerdict::Refused {
                own_digest: payload_digest(&ev.payload.encode()),
                reason: "local double-run divergence".into(),
            };
        }
        let own = ev.payload.encode();
        if &own != candidate {
            return NodeVerdict::Refused {
                own_digest: payload_digest(&own),
                reason: "payload differs from candidate".into(),
            };
        }
        NodeVerdict::Signed {
            signer: self.key.address(),
            sig: self.key.sign_prehash(&eip191_digest(&own)),
        }
    }
}

/// The registered attestor set for one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestorSet {
    pub epoch: u64,
    pub t: u8,
    pub members: Vec<Address>,
}

impl AttestorSet {
    pub fn m(&self) -> u8 {
        self.members.len() as u8
    }
}

#[derive(Clone, Debug)]
pub struct Issuance {
    pub payload: AttestationPayload,
    pub bytes: [u8; PAYLOAD_LEN],
    pub digest: [u8; 32],
    /// (attestor index, signature), one per node; every node signed.
    pub sigs: Vec<(u8, [u8; 65])>,
}

/// Determinism / engine fault filed when attestors disagree. Issuance halts.
#[derive(Clone, Debug)]
pub struct EngineFault {
    pub candidate_digest: [u8; 32],
    pub verdicts: Vec<(u8, NodeVerdict)>,
}

impl EngineFault {
    pub fn disagreeing(&self) -> Vec<u8> {
        self.verdicts
            .iter()
            .filter(|(_, v)| !matches!(v, NodeVerdict::Signed { .. }))
            .map(|(i, _)| *i)
            .collect()
    }
}

#[derive(Debug)]
pub enum IssueError {
    /// The harness service could not produce a candidate (module rejected, corpus error).
    Candidate(String),
    /// The module failed a critical assertion: no credential is issued.
    CriticalFailure(AttestationPayload),
    Halted(EngineFault),
    BelowThreshold {
        got: usize,
        t: u8,
    },
}

/// The harness service's candidate: computed by node 0's code path on the coordinator host.
pub fn candidate(
    req: &AttestationRequest<'_>,
    corpus_key: &[u8; 32],
) -> Result<AttestationPayload, String> {
    let corpus = req.corpus.open(corpus_key).map_err(|e| format!("{e:?}"))?;
    let ev = evaluate_with(
        Submission {
            wasm: req.wasm,
            has_prob_outputs: req.has_prob_outputs,
            expiry: req.expiry,
            submission_time: req.submission_time,
        },
        &corpus,
        req.params,
        req.baseline,
        req.cost,
        req.iface,
    )
    .map_err(|e| format!("{e:?}"))?;
    if !ev.parity() {
        return Err("double-run divergence on the harness host".into());
    }
    Ok(ev.payload)
}

/// Runs every node in parallel against the candidate. All must sign; any refusal halts.
#[allow(clippy::result_large_err)]
pub fn issue(
    nodes: &[AttestorNode],
    set: &AttestorSet,
    req: &AttestationRequest<'_>,
    corpus_key: &[u8; 32],
) -> Result<Issuance, IssueError> {
    let payload = candidate(req, corpus_key).map_err(IssueError::Candidate)?;
    if payload.critical_failed {
        return Err(IssueError::CriticalFailure(payload));
    }
    let bytes = payload.encode();
    let verdicts: Vec<(u8, NodeVerdict)> = std::thread::scope(|s| {
        let hs: Vec<_> = nodes
            .iter()
            .map(|n| s.spawn(|| (n.index, n.attest(req, &bytes))))
            .collect();
        hs.into_iter()
            .map(|h| h.join().expect("attestor thread"))
            .collect()
    });
    let digest = payload_digest(&bytes);
    if verdicts
        .iter()
        .any(|(_, v)| !matches!(v, NodeVerdict::Signed { .. }))
    {
        return Err(IssueError::Halted(EngineFault {
            candidate_digest: digest,
            verdicts,
        }));
    }
    let sigs: Vec<(u8, [u8; 65])> = verdicts
        .into_iter()
        .filter_map(|(i, v)| match v {
            NodeVerdict::Signed { sig, .. } => Some((i, sig)),
            _ => None,
        })
        .collect();
    let got = verify_threshold(&bytes, &sigs.iter().map(|x| x.1).collect::<Vec<_>>(), set)
        .map_err(|_| IssueError::BelowThreshold {
            got: sigs.len(),
            t: set.t,
        })?;
    if got < set.t as usize {
        return Err(IssueError::BelowThreshold { got, t: set.t });
    }
    Ok(Issuance {
        payload,
        bytes,
        digest,
        sigs,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum ThresholdError {
    BadSignature(usize),
    UnknownAttestor(Address),
    DuplicateAttestor(Address),
    BelowThreshold { got: usize, t: u8 },
    WrongLength,
}

/// Mirror of `CrucibleRegistry.issue` signature checks: distinct, registered, ≥ t.
pub fn verify_threshold(
    payload: &[u8],
    sigs: &[[u8; 65]],
    set: &AttestorSet,
) -> Result<usize, ThresholdError> {
    if payload.len() != PAYLOAD_LEN {
        return Err(ThresholdError::WrongLength);
    }
    let d = eip191_digest(payload);
    let mut seen = BTreeSet::new();
    for (i, s) in sigs.iter().enumerate() {
        let a = recover(&d, s).ok_or(ThresholdError::BadSignature(i))?;
        if !set.members.contains(&a) {
            return Err(ThresholdError::UnknownAttestor(a));
        }
        if !seen.insert(a) {
            return Err(ThresholdError::DuplicateAttestor(a));
        }
    }
    if seen.len() < set.t as usize {
        return Err(ThresholdError::BelowThreshold {
            got: seen.len(),
            t: set.t,
        });
    }
    Ok(seen.len())
}
