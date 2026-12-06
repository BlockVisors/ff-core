use crate::memo::VerifyMemo;
use ff_wire::SignedRequest;
use k256::ecdsa::{signature::Signer, signature::Verifier, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

pub const STATE_MACHINE_VERSION: u32 = 1;

/// D9 proposal header (Arch §7.4). `neighbor_refs` is empty in v1 (D10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchHeader {
    pub epoch: u64,
    pub batch_seq: u64,
    pub prev_header_hash: [u8; 32],
    pub first_seq_no: u64,
    pub request_count: u32,
    pub batch_time_ns: u64,
    pub state_machine_version: u32,
    pub requests_hash: [u8; 32],
    pub result_commitment: [u8; 32],
    pub batch_chain_commitment: [u8; 32],
    pub neighbor_refs: Vec<[u8; 32]>,
}

impl BatchHeader {
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ff-batch-header/v1");
        h.update(self.epoch.to_be_bytes());
        h.update(self.batch_seq.to_be_bytes());
        h.update(self.prev_header_hash);
        h.update(self.first_seq_no.to_be_bytes());
        h.update(self.request_count.to_be_bytes());
        h.update(self.batch_time_ns.to_be_bytes());
        h.update(self.state_machine_version.to_be_bytes());
        h.update(self.requests_hash);
        h.update(self.result_commitment);
        h.update(self.batch_chain_commitment);
        h.update((self.neighbor_refs.len() as u32).to_be_bytes());
        for r in &self.neighbor_refs {
            h.update(r);
        }
        h.finalize().into()
    }
}

/// Ordered requests plus the leader's ordering decisions. `skipped[i]` marks requests the leader's
/// sequencer timed out (VerifyTimeout); that is an ordering decision followers replay. Validity of
/// every other signature is recomputed by each follower.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchBody {
    pub requests: Vec<SignedRequest>,
    pub skipped: Vec<bool>,
    /// L1 deposits this batch consumes, in id order, continuing the book's deposit cursor.
    /// Applied before the requests. Each replica checks them against its own L1 view.
    pub deposits: Vec<ff_settle::chains::Deposit>,
    /// L1 forced-inclusion entries this batch covers, in queue order, continuing the book's
    /// forced cursor. Applied after the deposits and before the requests.
    pub forced: Vec<crate::bridge::ForcedItem>,
    /// Governed config records this batch applies, by proposal id. Applied first, before the
    /// deposits (see [`crate::config`]).
    pub config: Vec<crate::config::SignedBookConfig>,
}

impl BatchBody {
    pub fn requests_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ff-requests/v1");
        for (r, s) in self.requests.iter().zip(&self.skipped) {
            h.update(r.req.encode());
            h.update(r.pubkey);
            h.update(r.signature);
            h.update([*s as u8]);
        }
        // Deposits are hashed only when present, so batches without bridge flows keep the hash
        // they had before deposits existed.
        if !self.deposits.is_empty() {
            h.update(b"ff-deposits/v1");
            for d in &self.deposits {
                h.update(deposit_digest(d));
            }
        }
        if !self.config.is_empty() {
            h.update(b"ff-config/v1");
            for c in &self.config {
                h.update(c.hash());
            }
        }
        if !self.forced.is_empty() {
            h.update(b"ff-forced/v1");
            for f in &self.forced {
                h.update(f.entry.index.to_be_bytes());
                h.update(f.entry.digest);
                h.update([f.entry.kind, f.verdict]);
                h.update(f.entry.queued_at_ns.to_be_bytes());
                match &f.request {
                    Some(r) => {
                        h.update([1]);
                        h.update(r.req.encode());
                        h.update(r.pubkey);
                        h.update(r.signature);
                    }
                    None => h.update([0]),
                }
            }
        }
        h.finalize().into()
    }
}

/// Placeholder for the arithmetic-friendly chain (A9): absorbs each request digest and the batch
/// result commitment into the previous chain value.
pub fn chain_commitment(
    prev: &[u8; 32],
    body: &BatchBody,
    result_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut c = *prev;
    for r in &body.config {
        c = Sha256::new()
            .chain_update(b"ff-chain-cfg")
            .chain_update(c)
            .chain_update(r.digest())
            .finalize()
            .into();
    }
    for d in &body.deposits {
        c = Sha256::new()
            .chain_update(b"ff-chain-dep")
            .chain_update(c)
            .chain_update(deposit_digest(d))
            .finalize()
            .into();
    }
    for f in &body.forced {
        c = Sha256::new()
            .chain_update(b"ff-chain-frc")
            .chain_update(c)
            .chain_update(f.entry.digest)
            .chain_update([f.verdict])
            .finalize()
            .into();
    }
    for r in &body.requests {
        c = Sha256::new()
            .chain_update(b"ff-chain-req")
            .chain_update(c)
            .chain_update(r.req.digest())
            .finalize()
            .into();
    }
    Sha256::new()
        .chain_update(b"ff-chain-res")
        .chain_update(c)
        .chain_update(result_commitment)
        .finalize()
        .into()
}

/// Digest of one L1 deposit as a batch carries it: the deposit-chain entry (C7) under a zero
/// head, which binds every field.
pub fn deposit_digest(d: &ff_settle::chains::Deposit) -> [u8; 32] {
    ff_settle::chains::deposit_next(&[0; 32], d)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Prepare = 0,
    Commit = 1,
}

/// Vote (Arch §7.4): epoch, batch_seq, header_hash, result_commitment, batch_chain_commitment, voter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub phase: Phase,
    pub epoch: u64,
    pub batch_seq: u64,
    pub header_hash: [u8; 32],
    pub result_commitment: [u8; 32],
    pub batch_chain_commitment: [u8; 32],
    pub voter: u32,
    pub sig: Vec<u8>,
}

impl Vote {
    pub fn message(
        phase: Phase,
        epoch: u64,
        batch_seq: u64,
        hh: &[u8; 32],
        rc: &[u8; 32],
        cc: &[u8; 32],
        voter: u32,
    ) -> Vec<u8> {
        let mut m = b"ff-vote/v1".to_vec();
        m.push(phase as u8);
        m.extend(epoch.to_be_bytes());
        m.extend(batch_seq.to_be_bytes());
        m.extend(hh);
        m.extend(rc);
        m.extend(cc);
        m.extend(voter.to_be_bytes());
        m
    }
    pub fn sign(phase: Phase, h: &BatchHeader, voter: u32, key: &SigningKey) -> Self {
        let hh = h.hash();
        let m = Self::message(
            phase,
            h.epoch,
            h.batch_seq,
            &hh,
            &h.result_commitment,
            &h.batch_chain_commitment,
            voter,
        );
        let sig: Signature = key.sign(&m);
        Self {
            phase,
            epoch: h.epoch,
            batch_seq: h.batch_seq,
            header_hash: hh,
            result_commitment: h.result_commitment,
            batch_chain_commitment: h.batch_chain_commitment,
            voter,
            sig: sig.to_vec(),
        }
    }
    pub fn verify(&self, keys: &[VerifyingKey]) -> bool {
        let Some(k) = keys.get(self.voter as usize) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&self.sig) else {
            return false;
        };
        k.verify(
            &Self::message(
                self.phase,
                self.epoch,
                self.batch_seq,
                &self.header_hash,
                &self.result_commitment,
                &self.batch_chain_commitment,
                self.voter,
            ),
            &sig,
        )
        .is_ok()
    }
    /// [`Vote::verify`], through the harness memo when one is given.
    pub fn verify_with(&self, keys: &[VerifyingKey], memo: Option<&VerifyMemo>) -> bool {
        let Some(m) = memo else {
            return self.verify(keys);
        };
        let mut h = Sha256::new();
        h.update(b"ff-memo/vote");
        h.update(Self::message(
            self.phase,
            self.epoch,
            self.batch_seq,
            &self.header_hash,
            &self.result_commitment,
            &self.batch_chain_commitment,
            self.voter,
        ));
        h.update(&self.sig);
        m.check(h.finalize().into(), || self.verify(keys))
    }
}

/// Quorum certificate: 2f+1 matching votes from distinct voters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qc {
    pub phase: Phase,
    pub epoch: u64,
    pub batch_seq: u64,
    pub header_hash: [u8; 32],
    pub votes: Vec<Vote>,
}

impl Qc {
    pub fn verify(&self, keys: &[VerifyingKey], quorum: usize) -> bool {
        self.verify_with(keys, quorum, None)
    }
    /// [`Qc::verify`], checking each vote through the harness memo when one is given.
    pub fn verify_with(
        &self,
        keys: &[VerifyingKey],
        quorum: usize,
        memo: Option<&VerifyMemo>,
    ) -> bool {
        let mut seen = vec![false; keys.len()];
        let mut n = 0;
        for v in &self.votes {
            if v.phase != self.phase
                || v.epoch != self.epoch
                || v.batch_seq != self.batch_seq
                || v.header_hash != self.header_hash
                || !v.verify_with(keys, memo)
            {
                return false;
            }
            if !std::mem::replace(&mut seen[v.voter as usize], true) {
                n += 1;
            }
        }
        n >= quorum
    }
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([self.phase as u8]);
        h.update(self.epoch.to_be_bytes());
        h.update(self.batch_seq.to_be_bytes());
        h.update(self.header_hash);
        for v in &self.votes {
            h.update(v.voter.to_be_bytes());
            h.update(&v.sig);
        }
        h.finalize().into()
    }
}

/// Signed checkpoint vote over (batch_seq, state_root).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointVote {
    pub batch_seq: u64,
    pub state_root: [u8; 32],
    pub voter: u32,
    pub sig: Vec<u8>,
}

impl CheckpointVote {
    fn msg(seq: u64, root: &[u8; 32], voter: u32) -> Vec<u8> {
        let mut m = b"ff-checkpoint/v1".to_vec();
        m.extend(seq.to_be_bytes());
        m.extend(root);
        m.extend(voter.to_be_bytes());
        m
    }
    pub fn sign(batch_seq: u64, state_root: [u8; 32], voter: u32, key: &SigningKey) -> Self {
        let s: Signature = key.sign(&Self::msg(batch_seq, &state_root, voter));
        Self {
            batch_seq,
            state_root,
            voter,
            sig: s.to_vec(),
        }
    }
    pub fn verify(&self, keys: &[VerifyingKey]) -> bool {
        let (Some(k), Ok(s)) = (
            keys.get(self.voter as usize),
            Signature::from_slice(&self.sig),
        ) else {
            return false;
        };
        k.verify(&Self::msg(self.batch_seq, &self.state_root, self.voter), &s)
            .is_ok()
    }
    /// [`CheckpointVote::verify`], through the harness memo when one is given.
    pub fn verify_with(&self, keys: &[VerifyingKey], memo: Option<&VerifyMemo>) -> bool {
        let Some(m) = memo else {
            return self.verify(keys);
        };
        let mut h = Sha256::new();
        h.update(b"ff-memo/checkpoint");
        h.update(Self::msg(self.batch_seq, &self.state_root, self.voter));
        h.update(&self.sig);
        m.check(h.finalize().into(), || self.verify(keys))
    }
}

#[derive(Clone, Debug)]
pub enum Msg {
    Propose {
        header: BatchHeader,
        body: BatchBody,
    },
    Vote(Vote),
    PrepareQc(Qc),
    CommitQc(Qc),
    /// Fault report when a follower's recomputation disagrees (Arch §6.5 step 4).
    Fault {
        from: u32,
        epoch: u64,
        batch_seq: u64,
        reason: String,
    },
    /// Carries the locked QC together with the header and body it certifies, so the new leader can
    /// re-propose a possibly-committed batch even if it never saw it.
    ViewChange {
        from: u32,
        new_epoch: u64,
        locked: Option<(Qc, BatchHeader, BatchBody)>,
        committed_seq: u64,
    },
    NewView {
        epoch: u64,
        high_qc: Option<Qc>,
    },
    Checkpoint(CheckpointVote),
    /// State transfer request / response for lagging replicas.
    SyncRequest {
        from: u32,
        have_seq: u64,
    },
    SyncResponse {
        batches: Vec<(BatchHeader, BatchBody, Qc)>,
    },
}
