use crate::memo::VerifyMemo;
use crate::msg::*;
use ff_book::{Engine, Outcome, Verdict};
use ff_wire::SignedRequest;
use k256::ecdsa::{SigningKey, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};

/// Test hooks for Byzantine leaders (never compiled into a production replica role).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behavior {
    Honest,
    Equivocate,
    BadResult,
    Silent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplicaFault {
    CommitmentMismatch,
    BadProposal(&'static str),
    /// A peer's sync answer that does not follow this replica's last committed batch: the
    /// batch's sequence number, and the first bytes of the hash it names and of this
    /// replica's own last header hash.
    SyncMismatch {
        seq: u64,
        theirs: [u8; 4],
        ours: [u8; 4],
    },
    /// A peer holds a certified batch at a height where this replica committed a different one
    /// (not merely the same batch under another view's header).
    ConflictingCommit {
        seq: u64,
    },
}

#[derive(Clone)]
struct Spec {
    header: BatchHeader,
    body: BatchBody,
    mark: u64,
    outcomes: Vec<Outcome>,
    chain_before: [u8; 32],
}

#[derive(Clone)]
pub struct Checkpoint {
    pub batch_seq: u64,
    pub state_root: [u8; 32],
    pub votes: Vec<CheckpointVote>,
    snapshot: Engine,
    chain: [u8; 32],
    header_hash: [u8; 32],
    unspent: Unspent,
}

/// Committed requests whose nonce the account has not yet consumed (they were rejected ahead
/// of the account's nonce), keyed (trader, nonce, digest). Requests the engine executed, or
/// whose nonce the account has passed, can never execute again, so these are the only ones a
/// late replay could still land. An entry leaves the set when the account's nonce passes it
/// or when batch time passes its signed expiry (a replay after that is refused as expired),
/// so the set is bounded by time as well as by account state (open item H-1).
#[derive(Clone, Default)]
struct Unspent {
    by_key: BTreeMap<(u32, u64, [u8; 32]), u64>,
    by_expiry: BTreeSet<(u64, u32, u64, [u8; 32])>,
}

impl Unspent {
    fn insert(&mut self, t: u32, nonce: u64, d: [u8; 32], expires: u64) {
        if self.by_key.insert((t, nonce, d), expires).is_none() {
            self.by_expiry.insert((expires, t, nonce, d));
        }
    }
    fn contains(&self, t: u32, nonce: u64, d: &[u8; 32]) -> bool {
        self.by_key.contains_key(&(t, nonce, *d))
    }
    fn remove(&mut self, k: (u32, u64, [u8; 32])) {
        if let Some(e) = self.by_key.remove(&k) {
            self.by_expiry.remove(&(e, k.0, k.1, k.2));
        }
    }
    /// Account `t` has consumed every nonce below `n`.
    fn spend_below(&mut self, t: u32, n: u64) {
        let spent: Vec<_> = self
            .by_key
            .range((t, 0, [0; 32])..(t, n, [0; 32]))
            .map(|(k, _)| *k)
            .collect();
        for k in spent {
            self.remove(k);
        }
    }
    /// Batch time reached `now`: anything that expired before it can no longer execute.
    fn expire_before(&mut self, now: u64) {
        while let Some(&(e, t, n, d)) = self.by_expiry.first() {
            if e >= now {
                break;
            }
            self.by_expiry.pop_first();
            self.by_key.remove(&(t, n, d));
        }
    }
    fn len(&self) -> usize {
        self.by_key.len()
    }
}

/// What a replica must keep across a crash ([`Replica::safety_state`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SafetyState {
    pub epoch: u64,
    /// (phase, epoch, batch, header hash) of every vote it signed for a batch not yet
    /// committed.
    pub signed: Vec<(u8, u64, u64, [u8; 32])>,
    pub locked: Option<(Qc, BatchHeader, BatchBody)>,
    /// The header and batch this replica last proposed as leader, for a batch not yet
    /// committed. A leader that restarts in the same view proposes it again: a fresh batch
    /// would carry a new batch time, so a header it already signed another of.
    pub proposed: Option<(BatchHeader, BatchBody)>,
}

/// Why checkpoint bytes were refused ([`Checkpoint::decode`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointImageError {
    BadMagic,
    Truncated,
    BadValue(&'static str),
    Book(ff_book::ImageError),
    Trailing(usize),
}

const CHECKPOINT_MAGIC: &[u8] = b"ff-checkpoint/v1";

impl Checkpoint {
    /// The checkpoint as bytes (`ff-checkpoint/v1`): what a node writes to disk and ships to a
    /// peer that is too far behind for the log. The book image is [`Engine::encode_image`].
    pub fn encode(&self) -> Vec<u8> {
        let mut o = CHECKPOINT_MAGIC.to_vec();
        o.extend(self.batch_seq.to_be_bytes());
        o.extend(self.state_root);
        o.extend(self.chain);
        o.extend(self.header_hash);
        o.extend((self.votes.len() as u32).to_be_bytes());
        for v in &self.votes {
            o.extend(v.voter.to_be_bytes());
            o.extend((v.sig.len() as u32).to_be_bytes());
            o.extend(&v.sig);
        }
        o.extend((self.unspent.by_key.len() as u64).to_be_bytes());
        for ((t, n, d), e) in &self.unspent.by_key {
            o.extend(t.to_be_bytes());
            o.extend(n.to_be_bytes());
            o.extend(d);
            o.extend(e.to_be_bytes());
        }
        let img = self
            .snapshot
            .encode_image()
            .expect("checkpoint snapshots are taken at commit boundaries");
        o.extend((img.len() as u64).to_be_bytes());
        o.extend(img);
        o
    }

    /// Inverse of [`Checkpoint::encode`]. Checks the bytes are well formed and that the book's
    /// state root is the one the checkpoint names; the votes are checked by whoever installs it
    /// ([`Replica::install_checkpoint`]).
    pub fn decode(b: &[u8]) -> Result<Checkpoint, CheckpointImageError> {
        use CheckpointImageError as E;
        if !b.starts_with(CHECKPOINT_MAGIC) {
            return Err(E::BadMagic);
        }
        let mut i = CHECKPOINT_MAGIC.len();
        let mut take = |n: usize| -> Result<&[u8], E> {
            if b.len() - i < n {
                return Err(E::Truncated);
            }
            i += n;
            Ok(&b[i - n..i])
        };
        let batch_seq = u64::from_be_bytes(take(8)?.try_into().expect("8"));
        let state_root: [u8; 32] = take(32)?.try_into().expect("32");
        let chain: [u8; 32] = take(32)?.try_into().expect("32");
        let header_hash: [u8; 32] = take(32)?.try_into().expect("32");
        let nv = u32::from_be_bytes(take(4)?.try_into().expect("4")) as usize;
        if nv > 1024 {
            return Err(E::BadValue("votes"));
        }
        let mut votes = Vec::with_capacity(nv);
        for _ in 0..nv {
            let voter = u32::from_be_bytes(take(4)?.try_into().expect("4"));
            let n = u32::from_be_bytes(take(4)?.try_into().expect("4")) as usize;
            if n > 128 {
                return Err(E::BadValue("vote signature"));
            }
            votes.push(CheckpointVote {
                batch_seq,
                state_root,
                voter,
                sig: take(n)?.to_vec(),
            });
        }
        let nu = u64::from_be_bytes(take(8)?.try_into().expect("8"));
        let mut unspent = Unspent::default();
        for _ in 0..nu {
            let e = take(52)?;
            let t = u32::from_be_bytes(e[0..4].try_into().expect("4"));
            let n = u64::from_be_bytes(e[4..12].try_into().expect("8"));
            let d: [u8; 32] = e[12..44].try_into().expect("32");
            let x = u64::from_be_bytes(e[44..52].try_into().expect("8"));
            unspent.insert(t, n, d, x);
        }
        if unspent.len() as u64 != nu {
            return Err(E::BadValue("unspent entry repeated"));
        }
        let ni = u64::from_be_bytes(take(8)?.try_into().expect("8"));
        let img = take(usize::try_from(ni).map_err(|_| E::Truncated)?)?;
        let book = Engine::decode_image(img, 1).map_err(E::Book)?;
        if i != b.len() {
            return Err(E::Trailing(b.len() - i));
        }
        if book.state_root() != state_root {
            return Err(E::BadValue("book does not match the state root"));
        }
        Ok(Checkpoint {
            batch_seq,
            state_root,
            votes,
            snapshot: book
                .checkpoint_image()
                .expect("restored at a commit boundary"),
            chain,
            header_hash,
            unspent,
        })
    }
}

const EVICT_EVERY_NS: u64 = 100_000_000;
/// Most recent faults a replica keeps for inspection.
pub const FAULTS_KEPT: usize = 256;
/// A follower that has held a request this long without any batch taking it sends it to the
/// leader, then again after each further wait. Normal commit latency is milliseconds, so a request
/// still pending after this is one the leader most likely never received (it was down, or the
/// client reached only some nodes).
const FORWARD_AFTER_NS: u64 = 1_000_000_000;
/// Most requests in one forward message (and most a leader takes from one).
pub const FORWARD_MAX: usize = 256;

/// What the replica did with a submitted request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Queued,
    /// Already waiting in the mempool.
    DuplicatePending,
    /// Byte-identical to a request this replica has committed (the gateway answers with the
    /// earlier receipt: DUPLICATE_COMMITTED).
    DuplicateCommitted,
    /// Past its signed expiry by this replica's latest batch time.
    Expired,
}

pub enum To {
    All,
    One(u32),
}

pub struct Config {
    pub n: u32,
    pub batch_max: usize,
    pub t_vc_ns: u64,
    pub max_skew_ns: u64,
    pub checkpoint_every: u64,
    /// Batches kept behind the stable checkpoint for serving sync and audits. Older batches,
    /// their receipts, roots and request digests are pruned; a peer that needs them gets the
    /// checkpoint instead (state transfer). `u64::MAX` keeps everything.
    pub retain_batches: u64,
}

pub struct Replica {
    pub id: u32,
    cfg: Config,
    key: SigningKey,
    peers: Vec<VerifyingKey>,
    /// Simulation only: signature results shared with the other in-process replicas.
    memo: Option<std::sync::Arc<VerifyMemo>>,
    /// Window attestation (S3); `None` unless set.
    pub(crate) attestor: Option<crate::attest::Attestor>,
    /// This replica's view of the L1 bridge; `None` without bridge flows.
    l1: Option<std::sync::Arc<dyn crate::bridge::L1View>>,
    /// Signed requests whose digests a client queued (or may queue) for forced inclusion.
    forced_held: BTreeMap<[u8; 32], SignedRequest>,
    /// Wall time of each batch body this replica executed, `(as leader, ns)`, oldest first,
    /// for the node to drain into its timing figures; at most [`EXEC_TIMES_MAX`] are kept.
    /// Observation only: nothing the protocol decides reads it.
    pub exec_times: Vec<(bool, u64)>,
    /// Requests dropped from the mempool because they expired before any batch took them.
    pub mempool_expired: u64,
    /// Requests this replica sent on to the leader after holding them for [`FORWARD_AFTER_NS`].
    pub forwarded: u64,
    /// Forwarded requests this replica took into its mempool (they were new to it).
    pub forwards_taken: u64,
    /// The last sync request this replica sent on seeing it was behind: (to, have_seq, when).
    last_sync_ask: Option<(u32, u64, u64)>,
    /// Ops keys that sign governed config records; `None`: no records accepted.
    ops: Option<crate::config::OpsKeys>,
    /// Signed config records offered to this replica, by proposal id, until consumed.
    config_held: BTreeMap<u64, crate::config::SignedBookConfig>,
    pub engine: Engine,
    pub epoch: u64,
    log: Vec<(BatchHeader, BatchBody, Qc)>,
    /// batch_seq of the last pruned batch: `log[i]` holds batch `log_base + i + 1`.
    log_base: u64,
    last_header_hash: [u8; 32],
    pub(crate) chain: [u8; 32],
    spec: Option<Spec>,
    locked: Option<(Qc, BatchHeader, BatchBody)>,
    /// Header hash this replica signed for each (phase, epoch, batch) not yet committed: it
    /// never signs a different header for the same slot, also across a restart (see
    /// [`SafetyState`]).
    signed: BTreeMap<(u8, u64, u64), [u8; 32]>,
    /// Bumped whenever what [`Replica::safety_state`] returns changes, so a node knows to
    /// write it before anything leaves.
    safety_gen: u64,
    votes: BTreeMap<(u8, u64, [u8; 32]), BTreeMap<u32, Vote>>,
    view_changes: BTreeMap<u64, BTreeMap<u32, (Option<(Qc, BatchHeader, BatchBody)>, u64)>>,
    ckpt_votes: BTreeMap<(u64, [u8; 32]), BTreeMap<u32, CheckpointVote>>,
    snapshots: BTreeMap<u64, (Engine, [u8; 32], [u8; 32], Unspent)>,
    pub stable_checkpoint: Option<Checkpoint>,
    mempool: BTreeMap<[u8; 32], (u64, SignedRequest)>, // digest -> (arrival order, request)
    /// Per mempool entry: the tick time it was first seen, or last forwarded to the leader.
    mempool_seen: BTreeMap<[u8; 32], u64>,
    arrivals: u64,
    committed_digests: BTreeSet<[u8; 32]>,
    unspent: Unspent,
    /// Batch time of the last committed batch (the replica's only notion of "now" for expiry).
    last_batch_time: u64,
    next_evict_ns: u64,
    last_progress_ns: u64,
    vc_backoff: u64,
    pub behavior: Behavior,
    /// The most recent faults this replica saw, at most [`FAULTS_KEPT`] (older ones leave as new
    /// ones arrive, so a long run with occasional faults does not grow it without end).
    pub faults_seen: std::collections::VecDeque<ReplicaFault>,
    /// Every fault seen since start, including those no longer in `faults_seen`.
    pub faults_total: u64,
    /// (batch_seq, state_root) after each commit, for divergence checks.
    pub roots: Vec<(u64, [u8; 32])>,
    pub receipts_released: u64,
    pub reverts: u64,
    pub state_transfers: u64,
    pending_alt: Option<(BatchHeader, BatchBody)>,
    /// A proposal for the batch after the next one, from the leader that sent it: it overtook
    /// the previous batch's commit. It is taken up once that commit lands, instead of being
    /// dropped (which would leave the round to end in a view change).
    early: Option<(u32, BatchHeader, BatchBody)>,
    /// Proposals taken up after waiting in `early`.
    pub early_taken: u64,
    awaiting_body: Option<Qc>,
    progress_mark: bool,
    /// Views this replica led and handed on because its proposal there went stale.
    pub views_handed_on: u64,
    /// When to announce the pending view change again; `None` once a batch has committed.
    vc_resend_at: Option<u64>,
    /// The latest view each peer has asked for, while later than this replica's own.
    peer_views: BTreeMap<u32, u64>,
    /// Views this replica joined because f+1 peers had already moved past it.
    pub views_joined: u64,
    /// Proposals sent again when the view they were made in formed after them.
    pub proposals_resent: u64,
    /// Times this replica swapped its last header for a peer's certified header of the same batch.
    pub headers_adopted: u64,
    /// The batch the last adopted header belongs to.
    pub last_adopted_seq: u64,
    /// Height and time of the last [`Replica::ask_reconcile`].
    reconcile_asked: Option<(u64, u64)>,
    /// The prepare certificate the leader of a view announced with it, by view.
    view_qc: Option<(u64, Qc)>,
    /// The last batch this replica proposed as leader.
    last_proposal: Option<(BatchHeader, BatchBody)>,
    /// `last_proposal` came back from the safety record after a restart, not from this run.
    proposal_restored: bool,
    /// Tick time of the last commit this replica saw.
    last_commit_ns: u64,
    pub pending_ckpt_for: Vec<(u32, u64)>,
    pub checkpoint_installs: u64,
    /// Test instrumentation: compare the state root after every revert with the last committed root.
    pub receipts: Vec<crate::receipt::FinalityReceipt>,
    now_hint: u64,
    pub check_reverts: bool,
    pub revert_root_mismatches: u64,
    genesis_root: [u8; 32],
}

/// Deterministic verdict for one sequenced request, from the batch's own time (never a local
/// clock): skipped at τ_v, outside its signed validity window, bad signature, or valid. Every
/// replica, follower and prover derives the same verdict from the same batch.
pub fn verdict(r: &SignedRequest, skipped: bool, batch_time_ns: u64) -> Verdict {
    verdict_with(r, skipped, batch_time_ns, None)
}

/// [`verdict`], with the signature check through the harness memo when one is given (the
/// result is identical; see [`crate::memo`]).
pub fn verdict_with(
    r: &SignedRequest,
    skipped: bool,
    batch_time_ns: u64,
    memo: Option<&VerifyMemo>,
) -> Verdict {
    if skipped {
        return Verdict::Skipped;
    }
    match r.req.check_expiry(batch_time_ns) {
        Err(ff_wire::ExpiryError::Expired) => return Verdict::Expired,
        Err(ff_wire::ExpiryError::TooFar) => return Verdict::ExpiryTooFar,
        Ok(()) => {}
    }
    if memo.map_or_else(|| r.verify(), |m| m.request(r)) {
        Verdict::Valid
    } else {
        Verdict::Invalid
    }
}

/// Forced requests a replica holds at most.
pub const FORCED_HELD_MAX: usize = 4_096;
/// Committed batches one sync response carries, at most; the requester asks again for more.
pub const SYNC_BATCHES_MAX: usize = 64;
/// A replica asks a peer for the same batches again no sooner than this.
pub const SYNC_ASK_EVERY_NS: u64 = 50_000_000;
/// Execution times a replica keeps until its node drains them.
pub const EXEC_TIMES_MAX: usize = 4_096;

pub fn quorum(n: u32) -> usize {
    (2 * ((n - 1) / 3) + 1) as usize
}

impl Replica {
    /// Simulation only: share signature results with the other replicas in this process
    /// (see [`crate::memo`]). Results are identical with or without it.
    pub fn set_verify_memo(&mut self, memo: std::sync::Arc<VerifyMemo>) {
        self.memo = Some(memo);
    }
}

impl Replica {
    pub fn new(
        id: u32,
        cfg: Config,
        key: SigningKey,
        peers: Vec<VerifyingKey>,
        engine: Engine,
    ) -> Self {
        let genesis = engine.state_root();
        let mut r = Self::raw(id, cfg, key, peers, engine);
        r.genesis_root = genesis;
        r
    }

    fn raw(
        id: u32,
        cfg: Config,
        key: SigningKey,
        peers: Vec<VerifyingKey>,
        engine: Engine,
    ) -> Self {
        Self {
            id,
            cfg,
            key,
            peers,
            memo: None,
            attestor: None,
            l1: None,
            forced_held: BTreeMap::new(),
            exec_times: Vec::new(),
            last_sync_ask: None,
            mempool_expired: 0,
            forwarded: 0,
            forwards_taken: 0,
            ops: None,
            config_held: BTreeMap::new(),
            engine,
            epoch: 0,
            log: Vec::new(),
            log_base: 0,
            last_header_hash: [0; 32],
            chain: [0; 32],
            spec: None,
            locked: None,
            signed: BTreeMap::new(),
            safety_gen: 0,
            votes: BTreeMap::new(),
            view_changes: BTreeMap::new(),
            ckpt_votes: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            stable_checkpoint: None,
            mempool: BTreeMap::new(),
            mempool_seen: BTreeMap::new(),
            arrivals: 0,
            committed_digests: BTreeSet::new(),
            unspent: Unspent::default(),
            last_batch_time: 0,
            next_evict_ns: 0,
            last_progress_ns: 0,
            vc_backoff: 1,
            behavior: Behavior::Honest,
            faults_seen: Default::default(),
            faults_total: 0,
            roots: Vec::new(),
            receipts_released: 0,
            reverts: 0,
            state_transfers: 0,
            pending_alt: None,
            early: None,
            early_taken: 0,
            awaiting_body: None,
            progress_mark: false,
            views_handed_on: 0,
            vc_resend_at: None,
            peer_views: BTreeMap::new(),
            views_joined: 0,
            proposals_resent: 0,
            headers_adopted: 0,
            last_adopted_seq: 0,
            reconcile_asked: None,
            view_qc: None,
            last_proposal: None,
            proposal_restored: false,
            last_commit_ns: 0,
            pending_ckpt_for: Vec::new(),
            checkpoint_installs: 0,
            receipts: Vec::new(),
            now_hint: 0,
            check_reverts: false,
            revert_root_mismatches: 0,
            genesis_root: [0; 32],
        }
    }

    pub fn leader_of(&self, epoch: u64) -> u32 {
        (epoch % self.cfg.n as u64) as u32
    }
    pub fn is_leader(&self) -> bool {
        self.leader_of(self.epoch) == self.id
    }
    pub fn committed_seq(&self) -> u64 {
        self.log_base + self.log.len() as u64
    }
    /// batch_seq of the last pruned batch (0 when nothing has been pruned).
    pub fn log_base(&self) -> u64 {
        self.log_base
    }
    /// A retained committed batch by sequence number.
    pub fn batch(&self, seq: u64) -> Option<&(BatchHeader, BatchBody, Qc)> {
        let i = seq.checked_sub(self.log_base + 1)?;
        self.log.get(usize::try_from(i).ok()?)
    }
    /// Retained-memory gauges: (log batches, receipts, digests, roots, votes, snapshots,
    /// unspent).
    pub fn retained(&self) -> [usize; 7] {
        [
            self.log.len(),
            self.receipts.len(),
            self.committed_digests.len(),
            self.roots.len(),
            self.votes.len() + self.ckpt_votes.len() + self.view_changes.len(),
            self.snapshots.len(),
            self.unspent.len(),
        ]
    }
    pub fn header_hashes(&self) -> Vec<[u8; 32]> {
        self.log.iter().map(|b| b.0.hash()).collect()
    }
    /// Entry counts of the replica's in-memory tables, for spotting one that keeps growing.
    pub fn table_sizes(&self) -> Vec<(&'static str, usize)> {
        vec![
            ("log", self.log.len()),
            ("committed_digests", self.committed_digests.len()),
            ("receipts", self.receipts.len()),
            ("roots", self.roots.len()),
            ("signed", self.signed.len()),
            ("votes", self.votes.len()),
            ("view_changes", self.view_changes.len()),
            ("ckpt_votes", self.ckpt_votes.len()),
            ("snapshots", self.snapshots.len()),
            ("mempool", self.mempool.len()),
            ("mempool_seen", self.mempool_seen.len()),
            ("unspent", self.unspent.by_key.len()),
            ("config_held", self.config_held.len()),
            ("faults_seen", self.faults_seen.len()),
            ("pending_ckpt_for", self.pending_ckpt_for.len()),
            ("verify_memo", self.memo.as_ref().map_or(0, |m| m.len())),
        ]
    }

    /// Hash of the header of the last batch this replica committed.
    pub fn last_header_hash(&self) -> [u8; 32] {
        self.last_header_hash
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }
    pub fn debug_state(&self) -> String {
        format!(
            "spec={:?} locked={:?} backoff={} last_progress={} vcs={:?}",
            self.spec
                .as_ref()
                .map(|s| (s.header.epoch, s.header.batch_seq)),
            self.locked.as_ref().map(|l| (l.0.epoch, l.0.batch_seq)),
            self.vc_backoff,
            self.last_progress_ns,
            self.view_changes
                .iter()
                .map(|(e, m)| (*e, m.len()))
                .collect::<Vec<_>>()
        )
    }
    /// Retained committed batches, oldest first; the first is batch `log_base() + 1`.
    pub fn log(&self) -> &[(BatchHeader, BatchBody, Qc)] {
        &self.log
    }

    pub fn submit(&mut self, r: SignedRequest) -> Admission {
        let d = r.req.digest();
        if self.committed_digests.contains(&d)
            || self.unspent.contains(r.req.trader_handle, r.req.nonce, &d)
        {
            return Admission::DuplicateCommitted;
        }
        if self.mempool.contains_key(&d) {
            return Admission::DuplicatePending;
        }
        if r.req.expires_at_ns < self.last_batch_time {
            return Admission::Expired;
        }
        self.arrivals += 1;
        self.mempool.insert(d, (self.arrivals, r));
        Admission::Queued
    }

    /// Drop mempool entries that expired before `now` (they could only be refused as expired).
    fn evict_expired(&mut self, now: u64) {
        let before = self.mempool.len();
        self.mempool.retain(|_, (_, r)| r.req.expires_at_ns >= now);
        self.mempool_expired += (before - self.mempool.len()) as u64;
    }

    /// Send the leader the requests this follower has held for [`FORWARD_AFTER_NS`] with no batch
    /// taking them. Without this, a request the leader never received (sent while it was down, or
    /// to only some nodes) waits until it expires, because the leader keeps committing newer
    /// requests and so no view change ever comes.
    fn forward_stale(&mut self, now: u64, out: &mut Vec<(To, Msg)>) {
        let mempool = &self.mempool;
        self.mempool_seen.retain(|d, _| mempool.contains_key(d));
        for d in self.mempool.keys() {
            self.mempool_seen.entry(*d).or_insert(now);
        }
        // A follower that is not committing is the one cut off or behind: what it holds has
        // most likely committed elsewhere already, and its links may be down. Forward only
        // while in step with the others.
        if self.is_leader() || now.saturating_sub(self.last_commit_ns) > FORWARD_AFTER_NS {
            return;
        }
        let mut due: Vec<(u64, [u8; 32])> = self
            .mempool_seen
            .iter()
            .filter(|(_, t)| now.saturating_sub(**t) >= FORWARD_AFTER_NS)
            .map(|(d, _)| (self.mempool[d].0, *d))
            .collect();
        if due.is_empty() {
            return;
        }
        due.sort_unstable();
        due.truncate(FORWARD_MAX);
        let requests: Vec<SignedRequest> = due
            .iter()
            .map(|(_, d)| {
                self.mempool_seen.insert(*d, now);
                self.mempool[d].1
            })
            .collect();
        self.forwarded += requests.len() as u64;
        out.push((
            To::One(self.leader_of(self.epoch)),
            Msg::Forward {
                from: self.id,
                requests,
            },
        ));
    }

    /// Requests a follower forwarded: each enters the mempool like a client submission, once its
    /// signature checks (a faulty follower cannot fill the mempool with requests nobody signed).
    fn on_forward(&mut self, requests: Vec<SignedRequest>) {
        for r in requests.into_iter().take(FORWARD_MAX) {
            let ok = self
                .memo
                .as_deref()
                .map_or_else(|| r.verify(), |m| m.request(&r));
            if ok && self.submit(r) == Admission::Queued {
                self.forwards_taken += 1;
            }
        }
    }

    fn note_fault(&mut self, f: ReplicaFault) {
        if self.faults_seen.len() >= FAULTS_KEPT {
            self.faults_seen.pop_front();
        }
        self.faults_seen.push_back(f);
        self.faults_total += 1;
    }

    /// Deterministic stand-in for the leader sequencer's τ_v decision.
    fn leader_skips(r: &SignedRequest) -> bool {
        r.req.digest()[0] % 97 == 0
    }

    fn execute(&mut self, body: &BatchBody, batch_time_ns: u64) -> Vec<Outcome> {
        let t = std::time::Instant::now();
        let o = crate::bridge::execute_body(
            &mut self.engine,
            body,
            batch_time_ns,
            self.memo.as_deref(),
        );
        self.note_exec(false, t);
        o
    }

    fn note_exec(&mut self, leader: bool, t: std::time::Instant) {
        if self.exec_times.len() < EXEC_TIMES_MAX {
            let ns = u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.exec_times.push((leader, ns));
        }
    }

    /// Sets the replica's view of the L1 bridge. Without one it proposes no deposits and
    /// refuses proposals that carry any.
    pub fn set_l1_view(&mut self, view: std::sync::Arc<dyn crate::bridge::L1View>) {
        self.l1 = Some(view);
    }

    /// Hands the replica a signed request a client queued (or will queue) for forced inclusion.
    /// Kept until a committed batch covers its digest; at most [`FORCED_HELD_MAX`] are held.
    pub fn offer_forced(&mut self, r: SignedRequest) {
        if self.forced_held.len() < FORCED_HELD_MAX {
            self.forced_held.insert(r.req.digest(), r);
        }
    }

    /// Sets the ops keys that sign governed config records. Without them the replica proposes
    /// no records and refuses bodies that carry any.
    pub fn set_ops_keys(&mut self, ops: crate::config::OpsKeys) {
        self.ops = Some(ops);
    }

    /// Hands the replica a signed config record (from the control plane). Kept until a
    /// committed batch consumes it. Ignored unless signed by the threshold of the ops keys, or
    /// once [`crate::config::CONFIG_HELD_MAX`] are held. Returns whether it is held.
    pub fn offer_config(&mut self, c: crate::config::SignedBookConfig) -> bool {
        let ok = self.ops.as_ref().is_some_and(|o| c.verify(o))
            && !self.engine.config_consumed(c.proposal_id)
            && self.config_held.len() < crate::config::CONFIG_HELD_MAX;
        if ok {
            self.config_held.insert(c.proposal_id, c);
        }
        ok
    }

    /// Number of config records this replica holds.
    pub fn config_held(&self) -> usize {
        self.config_held.len()
    }

    fn ready_config(&self, seq: u64) -> Vec<crate::config::SignedBookConfig> {
        if self.ops.is_none() {
            return Vec::new();
        }
        crate::config::next_config(&self.engine, &self.config_held, seq)
    }

    /// Number of forced requests this replica holds.
    pub fn forced_held(&self) -> usize {
        self.forced_held.len()
    }

    fn held_forced(&self) -> impl Fn(&[u8; 32]) -> Option<SignedRequest> + '_ {
        |d| self.forced_held.get(d).copied()
    }

    /// The forced entries this replica would propose at `now`.
    fn ready_forced(&self, now: u64) -> Vec<crate::bridge::ForcedItem> {
        match &self.l1 {
            Some(v) => {
                crate::bridge::next_forced(&self.engine, v.as_ref(), &self.held_forced(), now)
            }
            None => Vec::new(),
        }
    }

    /// Whether the next forced entry has waited past its deadline (a leader censoring it is
    /// replaced like a stalled one).
    fn forced_overdue(&self, now: u64) -> bool {
        self.l1.as_ref().is_some_and(|v| {
            v.confirmed_forced(self.engine.bridge().forced_processed + 1, now)
                .is_some_and(|e| {
                    now >= e
                        .queued_at_ns
                        .saturating_add(crate::bridge::FORCED_DEADLINE_NS)
                })
        })
    }

    fn revert_spec(&mut self) {
        if let Some(s) = self.spec.take() {
            self.engine.revert_to(s.mark);
            self.reverts += 1;
            if self.check_reverts {
                let golden = self.roots.last().map(|r| r.1).unwrap_or(self.genesis_root);
                if self.engine.state_root() != golden {
                    self.revert_root_mismatches += 1;
                }
            }
        }
    }

    // ------------------------------------------------------------------ timers

    pub fn tick(&mut self, now: u64, out: &mut Vec<(To, Msg)>) {
        if now >= self.next_evict_ns {
            self.evict_expired(now);
            self.forward_stale(now, out);
            self.next_evict_ns = now + EVICT_EVERY_NS;
        }
        if self.last_progress_ns == 0 || self.progress_mark {
            self.last_progress_ns = now;
            if self.progress_mark {
                self.last_commit_ns = now;
                // A commit ends any pending view change: nothing more to announce.
                self.vc_resend_at = None;
                // Requests for later views from before this commit are out of date.
                self.peer_views.clear();
            }
            self.progress_mark = false;
        }
        let waiting = self.spec.is_some()
            || !self.mempool.is_empty()
            || self.locked.is_some()
            || self.forced_overdue(now)
            // A deposit this replica's own L1 view confirms and no batch has taken: a leader
            // that leaves it out (or a proposal refused for it) ends in a view change.
            || self.deposits_waiting(now)
            // Likewise a governed config record due at the next batch. Without this, a round
            // lost while records were the only pending work (no client requests) would never
            // time out, and nothing would commit until a request arrived.
            || !self.ready_config(self.committed_seq() + 1).is_empty();
        // A view change still waiting for its new view is announced again every view-change
        // timeout (not backed off): messages sent while links were down are lost, and peers
        // that hear nothing cannot join it.
        if let Some(t) = self.vc_resend_at {
            if now >= t {
                self.vc_resend_at = Some(now + self.cfg.t_vc_ns);
                self.send_view_change(out);
            }
        }
        if waiting && now.saturating_sub(self.last_progress_ns) > self.cfg.t_vc_ns * self.vc_backoff
        {
            self.start_view_change(self.epoch + 1, now, out);
            return;
        }
        if self.is_leader() && self.spec.is_none() && self.behavior != Behavior::Silent {
            // Back from a restart in its own view, with a saved proposal for the next batch that
            // is now too old for any replica that has not voted for it already, and no way to
            // propose another for that slot: it hands the view on at once rather than leave the
            // others to time out on it.
            if self.proposal_restored
                && self.last_proposal.as_ref().is_some_and(|(h, _)| {
                    h.epoch == self.epoch
                        && h.batch_seq == self.committed_seq() + 1
                        && now.saturating_sub(h.batch_time_ns) > self.cfg.max_skew_ns
                        && self
                            .locked
                            .as_ref()
                            .is_none_or(|l| l.1.batch_time_ns != h.batch_time_ns)
                })
            {
                self.proposal_restored = false;
                self.views_handed_on += 1;
                self.start_view_change(self.epoch + 1, now, out);
                return;
            }
            if let Some((qc, h, b)) = self.locked.clone() {
                if qc.batch_seq == self.committed_seq() + 1
                    && self.view_changes.contains_key(&self.epoch)
                {
                    self.propose(Some((h, b)), now, out);
                    return;
                }
            }
            if !self.mempool.is_empty()
                || self.deposits_waiting(now)
                || !self.ready_forced(now).is_empty()
                || !self.ready_config(self.committed_seq() + 1).is_empty()
            {
                self.propose(None, now, out);
            }
        }
    }

    /// Whether this replica's L1 view confirms the next deposit by `now`.
    fn deposits_waiting(&self, now: u64) -> bool {
        self.l1.as_ref().is_some_and(|v| {
            v.confirmed_deposit(self.engine.bridge().deposits_consumed + 1, now)
                .is_some()
        })
    }

    fn start_view_change(&mut self, new_epoch: u64, now: u64, out: &mut Vec<(To, Msg)>) {
        self.revert_spec();
        self.epoch = new_epoch;
        self.last_progress_ns = now;
        self.vc_backoff = (self.vc_backoff * 2).min(16);
        // A replica that only missed a commit catches up from peers instead of needing a new view.
        out.push((
            To::All,
            Msg::SyncRequest {
                from: self.id,
                have_seq: self.committed_seq(),
            },
        ));
        self.vc_resend_at = Some(now + self.cfg.t_vc_ns);
        let leader = self.leader_of(new_epoch);
        if leader == self.id {
            let l = self.locked.clone();
            self.on_view_change(self.id, new_epoch, l, self.committed_seq(), now, out);
        }
        self.send_view_change(out);
    }

    /// This replica's request to move to its current view: in full to that view's leader, and
    /// without the locked batch to everyone else, so that replicas left in an earlier view (two
    /// sides of a split that timed out to different views, say) can see f+1 peers have moved on
    /// and join them instead of waiting out a backed-off timer.
    fn send_view_change(&self, out: &mut Vec<(To, Msg)>) {
        let leader = self.leader_of(self.epoch);
        for to in 0..self.cfg.n {
            if to == self.id {
                continue;
            }
            out.push((
                To::One(to),
                Msg::ViewChange {
                    from: self.id,
                    new_epoch: self.epoch,
                    locked: if to == leader {
                        self.locked.clone()
                    } else {
                        None
                    },
                    committed_seq: self.committed_seq(),
                },
            ));
        }
    }

    /// Joins a later view once f+1 peers have asked for one: at least one of them is honest, so
    /// this view has failed for it too. It joins the latest view that f+1 of them have reached.
    fn join_peer_views(&mut self, now: u64, out: &mut Vec<(To, Msg)>) {
        let epoch = self.epoch;
        self.peer_views.retain(|_, e| *e > epoch);
        let f = ((self.cfg.n - 1) / 3) as usize;
        let mut later: Vec<u64> = self.peer_views.values().copied().collect();
        if later.len() <= f {
            return;
        }
        later.sort_unstable_by(|a, b| b.cmp(a));
        let target = later[f];
        self.views_joined += 1;
        self.start_view_change(target, now, out);
        self.peer_views.retain(|_, e| *e > target);
    }

    // ------------------------------------------------------------------ leader

    fn propose(
        &mut self,
        reuse: Option<(BatchHeader, BatchBody)>,
        now: u64,
        out: &mut Vec<(To, Msg)>,
    ) {
        // A leader signs one header per view and height. If its proposal here was dropped (a
        // certificate for a header it does not hold, say), a fresh one would have a new batch
        // time and so a new header, which it and every replica that voted may not sign: that
        // proposal could never be certified. It proposes the same batch again instead.
        let reuse = reuse.or_else(|| {
            self.last_proposal
                .as_ref()
                .filter(|(h, _)| h.epoch == self.epoch && h.batch_seq == self.committed_seq() + 1)
                .cloned()
        });
        let (mut body, batch_time) = match reuse {
            Some((h, b)) => (b, h.batch_time_ns),
            None => {
                // Never propose what this batch would only refuse as expired.
                let mut items: Vec<(u64, SignedRequest)> = self
                    .mempool
                    .values()
                    .filter(|(_, r)| r.req.expires_at_ns >= now)
                    .cloned()
                    .collect();
                items.sort_by_key(|x| x.0);
                let reqs: Vec<SignedRequest> = items
                    .into_iter()
                    .take(self.cfg.batch_max)
                    .map(|x| x.1)
                    .collect();
                let skipped = reqs.iter().map(Self::leader_skips).collect();
                let deposits = match &self.l1 {
                    Some(v) => crate::bridge::next_deposits(&self.engine, v.as_ref(), now),
                    None => Vec::new(),
                };
                let forced = self.ready_forced(now);
                let config = self.ready_config(self.committed_seq() + 1);
                (
                    BatchBody {
                        requests: reqs,
                        skipped,
                        deposits,
                        forced,
                        config,
                    },
                    now,
                )
            }
        };
        let mark = self.engine.journal.producer_idx();
        let first_seq_no = mark;
        let t = std::time::Instant::now();
        let (outcomes, verdicts) = crate::bridge::execute_body_with_verdicts(
            &mut self.engine,
            &body,
            batch_time,
            self.memo.as_deref(),
        );
        self.note_exec(true, t);
        for (f, v) in body.forced.iter_mut().zip(verdicts) {
            f.verdict = v;
        }
        let mut rc = self
            .engine
            .result_commitment(mark, self.engine.journal.producer_idx());
        if self.behavior == Behavior::BadResult {
            rc[0] ^= 0xff;
        }
        let cc = chain_commitment(&self.chain, &body, &rc);
        let header = BatchHeader {
            epoch: self.epoch,
            batch_seq: self.committed_seq() + 1,
            prev_header_hash: self.last_header_hash,
            first_seq_no,
            request_count: body.requests.len() as u32,
            batch_time_ns: batch_time,
            state_machine_version: STATE_MACHINE_VERSION,
            requests_hash: body.requests_hash(),
            result_commitment: rc,
            batch_chain_commitment: cc,
            neighbor_refs: Vec::new(),
        };
        self.spec = Some(Spec {
            header: header.clone(),
            body: body.clone(),
            mark,
            outcomes,
            chain_before: self.chain,
        });
        self.last_proposal = Some((header.clone(), body.clone()));
        self.proposal_restored = false;
        self.safety_gen += 1;
        if self.behavior == Behavior::Equivocate && body.requests.len() > 1 {
            // Send a reordered batch to odd-numbered replicas.
            let mut alt = body.clone();
            alt.requests.reverse();
            alt.skipped.reverse();
            let mut shadow = self.engine.clone();
            shadow.revert_to(mark);
            let m2 = shadow.journal.producer_idx();
            crate::bridge::execute_body(&mut shadow, &alt, batch_time, self.memo.as_deref());
            let rc2 = shadow.result_commitment(m2, shadow.journal.producer_idx());
            let h2 = BatchHeader {
                requests_hash: alt.requests_hash(),
                result_commitment: rc2,
                batch_chain_commitment: chain_commitment(&self.chain, &alt, &rc2),
                ..header.clone()
            };
            for p in 0..self.cfg.n {
                if p != self.id {
                    let m = if p % 2 == 1 {
                        Msg::Propose {
                            header: h2.clone(),
                            body: alt.clone(),
                        }
                    } else {
                        Msg::Propose {
                            header: header.clone(),
                            body: body.clone(),
                        }
                    };
                    out.push((To::One(p), m));
                }
            }
            // A Byzantine leader votes for both.
            let v2 = Vote::sign(Phase::Prepare, &h2, self.id, &self.key);
            self.collect_vote(v2, out);
        } else {
            out.push((
                To::All,
                Msg::Propose {
                    header: header.clone(),
                    body,
                },
            ));
        }
        if let Some(v) = self.sign_vote(Phase::Prepare, &header) {
            self.collect_vote(v, out);
        }
    }

    /// Signs this replica's vote for `header` in `phase`, unless it already signed a different
    /// header for the same (phase, epoch, batch): an honest replica never equivocates, and the
    /// record of what it signed survives restarts through [`Replica::safety_state`].
    fn sign_vote(&mut self, phase: Phase, header: &BatchHeader) -> Option<Vote> {
        let key = (phase as u8, header.epoch, header.batch_seq);
        let hh = header.hash();
        match self.signed.get(&key) {
            Some(prev) if *prev != hh => {
                self.note_fault(ReplicaFault::BadProposal("already signed another header"));
                return None;
            }
            Some(_) => {}
            None => {
                self.signed.insert(key, hh);
                self.safety_gen += 1;
            }
        }
        let v = Vote::sign(phase, header, self.id, &self.key);
        if let Some(m) = &self.memo {
            m.own_vote(&v);
        }
        Some(v)
    }

    /// The replicas' public keys, in replica order.
    pub fn peer_keys(&self) -> &[VerifyingKey] {
        &self.peers
    }

    /// What this replica must remember across a crash so that it never contradicts itself:
    /// its view, the header it signed per slot not yet committed, and its locked batch.
    pub fn safety_state(&self) -> SafetyState {
        let c = self.committed_seq();
        SafetyState {
            epoch: self.epoch,
            signed: self
                .signed
                .iter()
                .filter(|((_, _, s), _)| *s > c)
                .map(|(k, h)| (k.0, k.1, k.2, *h))
                .collect(),
            locked: self.locked.clone().filter(|l| l.0.batch_seq > c),
            proposed: self
                .last_proposal
                .clone()
                .filter(|(h, _)| h.epoch == self.epoch && h.batch_seq > c),
        }
    }

    /// Changes whenever [`Replica::safety_state`] may have changed (epoch changes are seen
    /// through the epoch itself).
    pub fn safety_gen(&self) -> (u64, u64) {
        (self.epoch, self.safety_gen)
    }

    /// Restores what [`Replica::safety_state`] returned before a restart, after the replica
    /// has replayed its committed batches. The view never goes back; the lock is kept only if
    /// its certificate checks out and it is still the next batch.
    pub fn restore_safety(&mut self, s: SafetyState) {
        self.epoch = self.epoch.max(s.epoch);
        let c = self.committed_seq();
        for (p, e, q, h) in s.signed {
            if q > c {
                self.signed.insert((p, e, q), h);
            }
        }
        if let Some(l) = s.locked {
            if l.0.batch_seq == c + 1
                && l.0.header_hash == l.1.hash()
                && l.0
                    .verify_with(&self.peers, quorum(self.cfg.n), self.memo.as_deref())
            {
                self.locked = Some(l);
            }
        }
        // Its own proposal is kept only if it is still for the next batch in the current view,
        // and is the header it signed for that slot.
        if let Some((h, b)) = s.proposed {
            let signed = self
                .signed
                .get(&(Phase::Prepare as u8, h.epoch, h.batch_seq));
            if h.epoch == self.epoch
                && h.batch_seq == c + 1
                && h.prev_header_hash == self.last_header_hash
                && h.requests_hash == b.requests_hash()
                && signed == Some(&h.hash())
            {
                self.last_proposal = Some((h, b));
                self.proposal_restored = true;
            }
        }
        self.safety_gen += 1;
    }

    fn collect_vote(&mut self, v: Vote, out: &mut Vec<(To, Msg)>) {
        if !self.is_leader()
            || v.epoch != self.epoch
            || v.batch_seq <= self.committed_seq()
            || !v.verify_with(&self.peers, self.memo.as_deref())
        {
            return;
        }
        let key = (v.phase as u8, v.batch_seq, v.header_hash);
        let set = self.votes.entry(key).or_default();
        set.insert(v.voter, v.clone());
        if set.len() == quorum(self.cfg.n) {
            let qc = Qc {
                phase: v.phase,
                epoch: v.epoch,
                batch_seq: v.batch_seq,
                header_hash: v.header_hash,
                votes: set.values().cloned().collect(),
            };
            match v.phase {
                Phase::Prepare => {
                    // Bundle the header/body that this QC certifies, so replicas that saw a different proposal can switch.
                    // A late vote can complete the quorum after this leader dropped its speculative batch (a
                    // commit/sync for that height arrived first, or it reverted while catching up). The QC is
                    // still genuine, so broadcast it alone; replicas without the body fetch it via sync.
                    let certified = self.find_certified(&qc);
                    out.push((To::All, Msg::PrepareQc(qc.clone())));
                    if let Some((h, b)) = certified {
                        out.push((To::All, Msg::Propose { header: h, body: b }));
                    }
                    self.on_prepare_qc(qc, out);
                }
                Phase::Commit => {
                    out.push((To::All, Msg::CommitQc(qc.clone())));
                    self.on_commit_qc(qc, 0, out);
                }
            }
        }
    }

    fn find_certified(&self, qc: &Qc) -> Option<(BatchHeader, BatchBody)> {
        let s = self
            .spec
            .as_ref()
            .filter(|s| s.header.batch_seq == qc.batch_seq && s.header.epoch == qc.epoch)?;
        if s.header.hash() == qc.header_hash {
            return Some((s.header.clone(), s.body.clone()));
        }
        // Equivocating leader: rebuild the alternate (reversed) proposal.
        let mut alt = s.body.clone();
        alt.requests.reverse();
        alt.skipped.reverse();
        let mut shadow = self.engine.clone();
        shadow.revert_to(s.mark);
        let m2 = shadow.journal.producer_idx();
        crate::bridge::execute_body(
            &mut shadow,
            &alt,
            s.header.batch_time_ns,
            self.memo.as_deref(),
        );
        let rc2 = shadow.result_commitment(m2, shadow.journal.producer_idx());
        let h2 = BatchHeader {
            requests_hash: alt.requests_hash(),
            result_commitment: rc2,
            batch_chain_commitment: chain_commitment(&s.chain_before, &alt, &rc2),
            ..s.header.clone()
        };
        (h2.hash() == qc.header_hash).then_some((h2, alt))
    }

    // ------------------------------------------------------------------ message handling

    pub fn handle(&mut self, now: u64, from: u32, msg: Msg, out: &mut Vec<(To, Msg)>) {
        self.handle_msg(now, from, msg, out);
        self.take_early(now, out);
    }

    /// Takes up a proposal held in `early` once the batch before it has committed; drops it once
    /// it can no longer apply (its slot committed, or a newer view began).
    fn take_early(&mut self, now: u64, out: &mut Vec<(To, Msg)>) {
        let Some((_, h, _)) = &self.early else {
            return;
        };
        let next = self.committed_seq() + 1;
        if h.batch_seq < next || h.epoch < self.epoch {
            self.early = None;
        } else if h.batch_seq == next {
            let (from, h, b) = self.early.take().expect("checked");
            self.early_taken += 1;
            self.on_propose(now, from, h, b, out);
        }
    }

    fn handle_msg(&mut self, now: u64, from: u32, msg: Msg, out: &mut Vec<(To, Msg)>) {
        self.now_hint = now;
        match msg {
            Msg::Propose { header, body } => self.on_propose(now, from, header, body, out),
            Msg::Vote(v) => {
                if v.phase == Phase::Commit || v.phase == Phase::Prepare {
                    self.collect_vote(v, out)
                }
            }
            Msg::PrepareQc(qc) => self.on_prepare_qc(qc, out),
            Msg::CommitQc(qc) => self.on_commit_qc(qc, from, out),
            Msg::Fault { .. } => {}
            Msg::ViewChange {
                from,
                new_epoch,
                locked,
                committed_seq,
            } => {
                let lk = locked.filter(|(q, h, b)| {
                    q.header_hash == h.hash() && h.requests_hash == b.requests_hash()
                });
                // The leader of this replica's view asking for a later one has given its view up
                // (see `on_view_change`): follow at once rather than wait for a timeout.
                let handed_on =
                    from != self.id && from == self.leader_of(self.epoch) && new_epoch > self.epoch;
                self.on_view_change(from, new_epoch, lk, committed_seq, now, out);
                if handed_on && new_epoch > self.epoch {
                    self.start_view_change(new_epoch, now, out);
                }
                if from != self.id && new_epoch > self.epoch {
                    let e = self.peer_views.entry(from).or_insert(new_epoch);
                    *e = (*e).max(new_epoch);
                    self.join_peer_views(now, out);
                }
            }
            Msg::NewView { epoch, high_qc } => {
                // The certificate the new view's leader will propose again: keep it, so that
                // proposal is not refused for its batch time (see `reproposes_certified`).
                if let Some(qc) = high_qc.filter(|q| {
                    from == self.leader_of(epoch)
                        && epoch >= self.epoch
                        && q.phase == Phase::Prepare
                        && q.batch_seq == self.committed_seq() + 1
                        && q.verify_with(&self.peers, quorum(self.cfg.n), self.memo.as_deref())
                }) {
                    self.view_qc = Some((epoch, qc));
                }
                if epoch > self.epoch || (epoch == self.epoch && self.spec.is_none()) {
                    if epoch > self.epoch {
                        self.revert_spec();
                    }
                    self.epoch = epoch;
                    self.last_progress_ns = now;
                }
            }
            Msg::Checkpoint(cv) => self.on_checkpoint(cv),
            Msg::SyncRequest { from, have_seq } => self.on_sync_request(from, have_seq, out),
            Msg::SyncResponse { batches } => self.on_sync_response(batches, now, out),
            Msg::Forward { requests, .. } => self.on_forward(requests),
        }
    }

    fn on_propose(
        &mut self,
        now: u64,
        from: u32,
        header: BatchHeader,
        body: BatchBody,
        out: &mut Vec<(To, Msg)>,
    ) {
        if from == self.id {
            return;
        }
        if header.epoch < self.epoch {
            return;
        }
        if header.epoch > self.epoch {
            self.revert_spec();
            self.epoch = header.epoch;
        }
        if from != self.leader_of(header.epoch) {
            self.note_fault(ReplicaFault::BadProposal("not leader"));
            return;
        }
        if header.batch_seq > self.committed_seq() + 1 {
            if header.batch_seq == self.committed_seq() + 2 {
                // Most likely it overtook the previous batch's commit certificate: hold it.
                self.early = Some((from, header, body));
            }
            self.ask_sync(from, out);
            return;
        }
        if header.batch_seq <= self.committed_seq() {
            // The leader is behind: it is proposing a batch this replica already committed (the
            // others committed it while this leader was cut off, say, and it now proposes its
            // locked copy again). It can only gather votes from replicas as far behind as it is,
            // so send it what it is missing instead of leaving it to time out.
            if header.batch_seq + SYNC_BATCHES_MAX as u64 > self.committed_seq() {
                self.on_sync_request(from, header.batch_seq - 1, out);
            }
            return;
        }
        if let Some(s) = &self.spec {
            if s.header.hash() == header.hash() {
                return;
            }
            // A different proposal for the same slot: only switch if it is certified (handled via PrepareQc) or newer epoch.
            if s.header.epoch == header.epoch
                && self
                    .locked
                    .as_ref()
                    .is_none_or(|l| l.0.header_hash != header.hash())
            {
                // Keep it for a possible PrepareQc switch.
                self.pending_alt = Some((header, body));
                return;
            }
            self.revert_spec();
        }
        let bad = |s: &mut Self, why: &'static str| {
            s.note_fault(ReplicaFault::BadProposal(why));
        };
        if header.prev_header_hash != self.last_header_hash {
            self.ask_reconcile(now, out);
            return bad(self, "prev_header_hash");
        }
        if header.state_machine_version != STATE_MACHINE_VERSION {
            return bad(self, "state_machine_version");
        }
        if header.batch_time_ns.abs_diff(now) > self.cfg.max_skew_ns
            && self
                .locked
                .as_ref()
                .is_none_or(|l| l.1.batch_time_ns != header.batch_time_ns)
            && !self.reproposes_certified(&header)
            // A header it already voted for passed this check then: a leader that restarted
            // proposes it again, unchanged, with its old batch time.
            && self.signed.get(&(Phase::Prepare as u8, header.epoch, header.batch_seq))
                != Some(&header.hash())
        {
            return bad(self, "batch_time skew");
        }
        if header.request_count as usize != body.requests.len()
            || body.skipped.len() != body.requests.len()
        {
            return bad(self, "request_count");
        }
        if header.requests_hash != body.requests_hash() {
            return bad(self, "requests_hash");
        }
        if !crate::bridge::deposits_valid(
            &self.engine,
            self.l1.as_deref(),
            &body.deposits,
            header.batch_time_ns,
        ) {
            return bad(self, "deposits");
        }
        if !crate::bridge::forced_valid(
            &self.engine,
            self.l1.as_deref(),
            &self.held_forced(),
            &body.forced,
            header.batch_time_ns,
        ) {
            return bad(self, "forced");
        }
        if !crate::config::config_valid(
            &self.engine,
            self.ops.as_ref(),
            &self.config_held,
            &body.config,
            header.batch_seq,
        ) {
            return bad(self, "config");
        }
        if !header.neighbor_refs.is_empty() {
            return bad(self, "neighbor_refs must be empty in v1");
        }
        let mark = self.engine.journal.producer_idx();
        // Re-verifies every signature (D2).
        let t = std::time::Instant::now();
        let (outcomes, verdicts) = crate::bridge::execute_body_with_verdicts(
            &mut self.engine,
            &body,
            header.batch_time_ns,
            self.memo.as_deref(),
        );
        self.note_exec(false, t);
        let rc = self
            .engine
            .result_commitment(mark, self.engine.journal.producer_idx());
        let cc = chain_commitment(&self.chain, &body, &rc);
        let verdicts_ok = body.forced.iter().map(|f| f.verdict).eq(verdicts);
        if rc != header.result_commitment || cc != header.batch_chain_commitment || !verdicts_ok {
            self.engine.revert_to(mark);
            self.reverts += 1;
            self.note_fault(ReplicaFault::CommitmentMismatch);
            out.push((
                To::All,
                Msg::Fault {
                    from: self.id,
                    epoch: header.epoch,
                    batch_seq: header.batch_seq,
                    reason: "commitment mismatch".into(),
                },
            ));
            self.start_view_change(self.epoch + 1, now, out);
            return;
        }
        let Some(v) = self.sign_vote(Phase::Prepare, &header) else {
            self.engine.revert_to(mark);
            return;
        };
        self.spec = Some(Spec {
            header,
            body,
            mark,
            outcomes,
            chain_before: self.chain,
        });
        out.push((To::One(from), Msg::Vote(v)));
        // The certificate may have arrived before the body.
        if let Some(qc) = self.awaiting_body.take() {
            if self
                .spec
                .as_ref()
                .is_some_and(|s| s.header.hash() == qc.header_hash)
            {
                self.on_prepare_qc(qc, out);
            } else {
                self.awaiting_body = Some(qc);
            }
        }
    }

    fn on_prepare_qc(&mut self, qc: Qc, out: &mut Vec<(To, Msg)>) {
        if qc.phase != Phase::Prepare
            || !qc.verify_with(&self.peers, quorum(self.cfg.n), self.memo.as_deref())
            || qc.batch_seq != self.committed_seq() + 1
        {
            return;
        }
        let matches = self
            .spec
            .as_ref()
            .is_some_and(|s| s.header.hash() == qc.header_hash);
        if !matches {
            // We executed a different (equivocated) proposal or none: switch to the certified one.
            if let Some((h, b)) = self
                .pending_alt
                .take()
                .filter(|(h, _)| h.hash() == qc.header_hash)
            {
                self.revert_spec();
                let mark = self.engine.journal.producer_idx();
                let outcomes = self.execute(&b, h.batch_time_ns);
                let rc = self
                    .engine
                    .result_commitment(mark, self.engine.journal.producer_idx());
                if rc != h.result_commitment {
                    self.engine.revert_to(mark);
                    return;
                }
                self.spec = Some(Spec {
                    header: h,
                    body: b,
                    mark,
                    outcomes,
                    chain_before: self.chain,
                });
            } else {
                self.revert_spec();
                self.awaiting_body = Some(qc);
                return;
            }
        }
        let s = self.spec.as_ref().expect("spec");
        let header = s.header.clone();
        self.locked = Some((qc.clone(), header.clone(), s.body.clone()));
        self.safety_gen += 1;
        let Some(v) = self.sign_vote(Phase::Commit, &header) else {
            return;
        };
        let leader = self.leader_of(qc.epoch);
        if leader == self.id {
            self.collect_vote(v, out);
        } else {
            out.push((To::One(leader), Msg::Vote(v)));
        }
    }

    fn on_commit_qc(&mut self, qc: Qc, from: u32, out: &mut Vec<(To, Msg)>) {
        if qc.phase != Phase::Commit
            || !qc.verify_with(&self.peers, quorum(self.cfg.n), self.memo.as_deref())
        {
            return;
        }
        if qc.batch_seq <= self.committed_seq() {
            return;
        }
        let ready = qc.batch_seq == self.committed_seq() + 1
            && self
                .spec
                .as_ref()
                .is_some_and(|s| s.header.hash() == qc.header_hash);
        if !ready {
            self.revert_spec();
            self.ask_sync(from, out);
            return;
        }
        let s = self.spec.take().expect("spec");
        self.commit(s.header, s.body, qc, s.outcomes, out);
    }

    fn commit(
        &mut self,
        header: BatchHeader,
        body: BatchBody,
        qc: Qc,
        outcomes: Vec<Outcome>,
        out: &mut Vec<(To, Msg)>,
    ) {
        let p = self.engine.journal.producer_idx();
        self.engine.journal.commit_to(p);
        self.last_header_hash = header.hash();
        self.chain = header.batch_chain_commitment;
        for r in &body.requests {
            let d = r.req.digest();
            self.committed_digests.insert(d);
            self.mempool.remove(&d);
        }
        for f in &body.forced {
            self.forced_held.remove(&f.entry.digest);
        }
        for c in &body.config {
            self.config_held.remove(&c.proposal_id);
        }
        // Publisher: LOCALLY_FINAL receipts only for committed batches (at or below commit_idx).
        let qh = qc.hash();
        for (r, o) in body.requests.iter().zip(&outcomes) {
            self.receipts.push(crate::receipt::build(
                r,
                o,
                header.batch_seq,
                qh,
                self.now_hint,
            ));
        }
        self.receipts_released += outcomes.len() as u64;
        let mut touched = BTreeSet::new();
        for r in &body.requests {
            let t = r.req.trader_handle;
            if let Some(n) = self.engine.try_nonce(t) {
                if r.req.nonce >= n {
                    self.unspent
                        .insert(t, r.req.nonce, r.req.digest(), r.req.expires_at_ns);
                }
                touched.insert((t, n));
            }
        }
        for (t, n) in touched {
            self.unspent.spend_below(t, n);
        }
        self.last_batch_time = self.last_batch_time.max(header.batch_time_ns);
        self.unspent.expire_before(self.last_batch_time);
        let seq = header.batch_seq;
        self.log.push((header, body, qc));
        self.votes.retain(|(_, s, _), _| *s > seq);
        self.signed.retain(|(_, _, s), _| *s > seq);
        self.locked = None;
        self.pending_alt = None;
        self.vc_backoff = 1;
        self.progress_mark = true;
        let root = self.engine.state_root();
        self.roots.push((seq, root));
        if let Some(a) = self.attestor.as_mut() {
            let body = &self.log.last().expect("just pushed").1;
            a.record(seq, root, self.chain, &self.engine, Some((body, &outcomes)));
        }
        if seq % self.cfg.checkpoint_every == 0 {
            let image = self
                .engine
                .checkpoint_image()
                .expect("journal fully committed at a commit boundary");
            self.snapshots.insert(
                seq,
                (
                    image,
                    self.chain,
                    self.last_header_hash,
                    self.unspent.clone(),
                ),
            );
            let cv = CheckpointVote::sign(seq, root, self.id, &self.key);
            out.push((To::All, Msg::Checkpoint(cv.clone())));
            self.on_checkpoint(cv);
        }
    }

    fn on_checkpoint(&mut self, cv: CheckpointVote) {
        if self
            .stable_checkpoint
            .as_ref()
            .is_some_and(|c| cv.batch_seq <= c.batch_seq)
            || !cv.verify_with(&self.peers, self.memo.as_deref())
        {
            return;
        }
        let set = self
            .ckpt_votes
            .entry((cv.batch_seq, cv.state_root))
            .or_default();
        set.insert(cv.voter, cv.clone());
        if set.len() >= quorum(self.cfg.n)
            && self
                .stable_checkpoint
                .as_ref()
                .is_none_or(|c| c.batch_seq < cv.batch_seq)
        {
            if let Some((snap, chain, hh, unspent)) = self.snapshots.get(&cv.batch_seq) {
                if snap.state_root() == cv.state_root {
                    let votes = set.values().cloned().collect();
                    self.stable_checkpoint = Some(Checkpoint {
                        batch_seq: cv.batch_seq,
                        state_root: cv.state_root,
                        votes,
                        snapshot: snap.clone(),
                        chain: *chain,
                        header_hash: *hh,
                        unspent: unspent.clone(),
                    });
                    self.snapshots.retain(|s, _| *s >= cv.batch_seq);
                    self.ckpt_votes.retain(|(s, _), _| *s >= cv.batch_seq);
                    self.prune(cv.batch_seq.saturating_sub(self.cfg.retain_batches));
                }
            }
        }
    }

    /// Drops committed history up to and including batch `upto` (never past the stable
    /// checkpoint, which the caller guarantees). Request digests of pruned batches leave the
    /// duplicate filter; replays of those requests are still refused by the engine's nonce.
    fn prune(&mut self, upto: u64) {
        if upto <= self.log_base {
            return;
        }
        let n = (upto - self.log_base) as usize;
        for (_, b, _) in self.log.drain(..n) {
            for r in &b.requests {
                self.committed_digests.remove(&r.req.digest());
            }
        }
        self.log_base = upto;
        let k = self.roots.partition_point(|(s, _)| *s <= upto);
        // Keep the newest root so revert checks still have a reference.
        let k = k.min(self.roots.len().saturating_sub(1));
        self.roots.drain(..k);
        let k = self.receipts.partition_point(|r| r.batch_seq <= upto);
        self.receipts.drain(..k);
    }

    fn on_view_change(
        &mut self,
        from: u32,
        new_epoch: u64,
        high: Option<(Qc, BatchHeader, BatchBody)>,
        committed_seq: u64,
        now: u64,
        out: &mut Vec<(To, Msg)>,
    ) {
        if self.leader_of(new_epoch) != self.id || new_epoch < self.epoch {
            return;
        }
        let set = self.view_changes.entry(new_epoch).or_default();
        set.insert(from, (high, committed_seq));
        if set.len() == quorum(self.cfg.n) {
            // This leader's own timer may have moved it to this view, and it proposed there,
            // before the others could join (links down, say). By the time a quorum has joined, that
            // proposal's batch time can be too old for them to accept, and it may not propose
            // another for the same slot. It hands the view on at once instead of leaving the
            // others to time out.
            // A re-proposed locked batch keeps its first batch time on purpose, however old;
            // handing the view on would only make the next leader propose it again.
            if self.spec.as_ref().is_some_and(|sp| {
                sp.header.epoch == new_epoch
                    && now.saturating_sub(sp.header.batch_time_ns) > self.cfg.max_skew_ns
                    && self
                        .locked
                        .as_ref()
                        .is_none_or(|l| l.1.batch_time_ns != sp.header.batch_time_ns)
            }) {
                self.views_handed_on += 1;
                self.start_view_change(new_epoch + 1, now, out);
                out.push((
                    To::All,
                    Msg::ViewChange {
                        from: self.id,
                        new_epoch: new_epoch + 1,
                        locked: self.locked.clone(),
                        committed_seq: self.committed_seq(),
                    },
                ));
                return;
            }
            // Highest certified-but-uncommitted batch among the quorum must be re-proposed.
            let best = set
                .values()
                .filter_map(|(h, _)| h.clone())
                .max_by_key(|(q, _, _)| (q.batch_seq, q.epoch));
            if new_epoch > self.epoch {
                self.revert_spec();
            }
            self.epoch = new_epoch;
            self.last_progress_ns = now;
            self.view_changes.retain(|e, _| *e >= new_epoch);
            if let Some(b) = best {
                if b.0.batch_seq == self.committed_seq() + 1
                    && b.0
                        .verify_with(&self.peers, quorum(self.cfg.n), self.memo.as_deref())
                {
                    self.locked = Some(b);
                    self.safety_gen += 1;
                }
            }
            out.push((
                To::All,
                Msg::NewView {
                    epoch: new_epoch,
                    high_qc: self.locked.as_ref().map(|l| l.0.clone()),
                },
            ));
            // A proposal this leader made in this view before the others joined (still fresh, or
            // it would have handed the view on above) went out while links were down: send it
            // again, or the others would only time out waiting for it.
            if self.behavior == Behavior::Honest {
                if let Some(sp) = self.spec.as_ref().filter(|sp| sp.header.epoch == new_epoch) {
                    self.proposals_resent += 1;
                    out.push((
                        To::All,
                        Msg::Propose {
                            header: sp.header.clone(),
                            body: sp.body.clone(),
                        },
                    ));
                }
            }
            self.tick(now, out);
        }
    }

    /// Asks `to` for the batches after this replica's last committed one, unless it asked the
    /// same peer for the same batches within [`SYNC_ASK_EVERY_NS`]. A replica behind sees a
    /// proposal and a certificate for every batch it is missing; without this it would ask
    /// again on each one while the first answer is still on its way.
    fn ask_sync(&mut self, to: u32, out: &mut Vec<(To, Msg)>) {
        let have_seq = self.committed_seq();
        let now = self.now_hint;
        if let Some((t, h, at)) = self.last_sync_ask {
            if t == to && h == have_seq && now < at.saturating_add(SYNC_ASK_EVERY_NS) {
                return;
            }
        }
        self.last_sync_ask = Some((to, have_seq, now));
        out.push((
            To::One(to),
            Msg::SyncRequest {
                from: self.id,
                have_seq,
            },
        ));
    }

    /// Whether `header` is the batch certified by the prepare certificate its view's leader
    /// announced, proposed again in this view: the same header but for the view it names. Such
    /// a proposal keeps the batch time it was first made with, which can be well in the past (a
    /// split, say), and a replica that did not lock it must still accept it.
    fn reproposes_certified(&self, header: &BatchHeader) -> bool {
        let Some((epoch, qc)) = &self.view_qc else {
            return false;
        };
        if *epoch != header.epoch || qc.batch_seq != header.batch_seq {
            return false;
        }
        let first = BatchHeader {
            epoch: qc.epoch,
            ..header.clone()
        };
        first.hash() == qc.header_hash
    }

    /// The batch after ours names a different header for our last batch. That happens when a
    /// batch was certified in one view and, its commit not yet seen by the others, proposed again
    /// in the next: same contents, but a header names its view, so a second hash. Asks every peer
    /// for its own copy of our last batch (at most once per [`SYNC_ASK_EVERY_NS`]) so that
    /// [`Replica::reconcile_last`] can compare them.
    fn ask_reconcile(&mut self, now: u64, out: &mut Vec<(To, Msg)>) {
        let seq = self.committed_seq();
        if seq == 0 || self.log.is_empty() {
            return;
        }
        if let Some((s, at)) = self.reconcile_asked {
            if s == seq && now < at.saturating_add(SYNC_ASK_EVERY_NS) {
                return;
            }
        }
        self.reconcile_asked = Some((seq, now));
        out.push((
            To::All,
            Msg::SyncRequest {
                from: self.id,
                have_seq: seq - 1,
            },
        ));
    }

    /// A peer's certified copy of the last batch this replica committed. If its header differs
    /// from ours only in the view it names (same place in the chain, same requests, same result,
    /// same chain commitment), both certify the same batch: adopt the peer's header, so that the
    /// batches after it link to ours. A different batch at the same height would mean two
    /// conflicting commits; it is refused and recorded.
    fn reconcile_last(&mut self, h: BatchHeader, b: BatchBody, qc: Qc) {
        let Some(ours) = self.log.last() else {
            return;
        };
        let hh = h.hash();
        if ours.0.hash() == hh {
            return;
        }
        if qc.phase != Phase::Commit
            || qc.header_hash != hh
            || qc.batch_seq != h.batch_seq
            || !qc.verify_with(&self.peers, quorum(self.cfg.n), self.memo.as_deref())
            || h.requests_hash != b.requests_hash()
        {
            return;
        }
        let o = &ours.0;
        let same = o.batch_seq == h.batch_seq
            && o.prev_header_hash == h.prev_header_hash
            && o.requests_hash == h.requests_hash
            && o.result_commitment == h.result_commitment
            && o.batch_chain_commitment == h.batch_chain_commitment
            && o.batch_time_ns == h.batch_time_ns
            && o.first_seq_no == h.first_seq_no
            && o.request_count == h.request_count;
        if !same {
            self.note_fault(ReplicaFault::ConflictingCommit { seq: h.batch_seq });
            return;
        }
        let last = self.log.len() - 1;
        let seq = h.batch_seq;
        self.log[last] = (h, b, qc);
        self.last_header_hash = hh;
        self.headers_adopted += 1;
        self.last_adopted_seq = seq;
    }

    /// Replays a header adopted before a restart (see [`Replica::reconcile_last`]): the stored
    /// copy of the last batch under its peers' header. Returns whether it was taken.
    pub fn replay_adopted(&mut self, (h, b, qc): (BatchHeader, BatchBody, Qc)) -> bool {
        let hh = h.hash();
        if h.batch_seq != self.committed_seq() {
            return false;
        }
        if self.last_header_hash == hh {
            return true;
        }
        self.reconcile_last(h, b, qc);
        self.last_header_hash == hh
    }

    fn on_sync_request(&mut self, from: u32, have_seq: u64, out: &mut Vec<(To, Msg)>) {
        if have_seq >= self.log_base {
            // At most SYNC_BATCHES_MAX: the requester asks again once it has applied them.
            let batches = self
                .log
                .iter()
                .skip((have_seq - self.log_base) as usize)
                .take(SYNC_BATCHES_MAX)
                .cloned()
                .collect::<Vec<_>>();
            if !batches.is_empty() {
                out.push((To::One(from), Msg::SyncResponse { batches }));
            }
        }
        if let Some(c) = &self.stable_checkpoint {
            // A replica that missed the checkpoint votes (partitioned, or messages lost) would
            // never see this checkpoint become stable, and so never prune. Re-send the 2f+1
            // votes; it stabilises the checkpoint once it has committed that far.
            if have_seq < c.batch_seq + self.cfg.checkpoint_every {
                for v in &c.votes {
                    out.push((To::One(from), Msg::Checkpoint(v.clone())));
                }
            }
            // Behind what we still hold: ship the checkpoint (state transfer). A replica we can
            // still serve from the log replays it instead, even if it is a checkpoint interval or
            // more behind: installing a checkpoint skips the batches in between, so that replica
            // would never apply them itself. (It used to be shipped one at 100 batches behind,
            // under half a second at full load, which a dropped link easily causes.)
            if have_seq < self.log_base {
                self.pending_ckpt_for.push((from, c.batch_seq));
            }
        }
    }

    fn on_sync_response(
        &mut self,
        batches: Vec<(BatchHeader, BatchBody, Qc)>,
        now: u64,
        out: &mut Vec<(To, Msg)>,
    ) {
        for (h, b, qc) in batches {
            if h.batch_seq == self.committed_seq() && !self.log.is_empty() {
                self.reconcile_last(h, b, qc);
                continue;
            }
            if h.batch_seq != self.committed_seq() + 1 {
                continue;
            }
            if qc.phase != Phase::Commit
                || qc.header_hash != h.hash()
                || !qc.verify_with(&self.peers, quorum(self.cfg.n), self.memo.as_deref())
            {
                return;
            }
            if h.prev_header_hash != self.last_header_hash {
                let four = |x: &[u8; 32]| [x[0], x[1], x[2], x[3]];
                self.note_fault(ReplicaFault::SyncMismatch {
                    seq: h.batch_seq,
                    theirs: four(&h.prev_header_hash),
                    ours: four(&self.last_header_hash),
                });
                self.ask_reconcile(now, out);
                return;
            }
            if h.requests_hash != b.requests_hash() {
                return;
            }
            self.revert_spec();
            let mark = self.engine.journal.producer_idx();
            let outs = self.execute(&b, h.batch_time_ns);
            let rc = self
                .engine
                .result_commitment(mark, self.engine.journal.producer_idx());
            if rc != h.result_commitment
                || chain_commitment(&self.chain, &b, &rc) != h.batch_chain_commitment
            {
                self.engine.revert_to(mark);
                self.note_fault(ReplicaFault::CommitmentMismatch);
                return;
            }
            self.commit(h, b, qc, outs, out);
            self.last_progress_ns = now;
            self.state_transfers += 1;
        }
    }

    /// State transfer from a 2f+1-signed checkpoint: restore the snapshot, then the log follows
    /// via sync. History before the checkpoint is not copied; the replica's log starts after it.
    pub fn install_checkpoint(&mut self, c: &Checkpoint) -> bool {
        let q = quorum(self.cfg.n);
        let ok_votes = c
            .votes
            .iter()
            .filter(|v| {
                v.batch_seq == c.batch_seq
                    && v.state_root == c.state_root
                    && v.verify_with(&self.peers, self.memo.as_deref())
            })
            .map(|v| v.voter)
            .collect::<BTreeSet<_>>()
            .len()
            >= q;
        if !ok_votes
            || c.snapshot.state_root() != c.state_root
            || c.batch_seq <= self.committed_seq()
        {
            return false;
        }
        self.spec = None;
        self.engine = Engine::from_image(&c.snapshot, self.engine.journal.capacity());
        self.chain = c.chain;
        if let Some(a) = self.attestor.as_mut() {
            a.record(c.batch_seq, c.state_root, c.chain, &self.engine, None);
        }
        self.last_header_hash = c.header_hash;
        self.log.clear();
        self.log_base = c.batch_seq;
        self.committed_digests.clear();
        self.receipts.clear();
        self.unspent = c.unspent.clone();
        // Requests the checkpoint already covers: executed ones by nonce, rejected-ahead ones by
        // the unspent set.
        let (engine, unspent) = (&self.engine, &self.unspent);
        self.mempool.retain(|d, (_, r)| {
            let t = r.req.trader_handle;
            engine.try_nonce(t).is_none_or(|n| r.req.nonce >= n)
                && !unspent.contains(t, r.req.nonce, d)
        });
        self.votes.clear();
        self.snapshots.retain(|s, _| *s > c.batch_seq);
        // Every older root belongs to history the install replaced (the log restarts here), so
        // keep only the checkpoint's, as `prune` would.
        self.roots.clear();
        self.roots.push((c.batch_seq, c.state_root));
        self.stable_checkpoint = Some(c.clone());
        self.signed.retain(|(_, _, s), _| *s > c.batch_seq);
        self.locked = None;
        self.pending_alt = None;
        self.awaiting_body = None;
        self.state_transfers += 1;
        self.checkpoint_installs += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff_book::{AccountLimits, MarketCfg};
    use ff_wire::{Kind, OrderType, Request, Side};

    fn engine() -> Engine {
        let mut e = Engine::new(8, 64, 1 << 12, 0);
        e.config_add_market(MarketCfg {
            base: 0,
            quote: 1,
            window_lo: 1_000,
            window: 256,
            band_ticks: 0,
            maker_bps: 2,
            taker_bps: 5,
            open: true,
        });
        e.config_account(
            1,
            AccountLimits {
                max_order_qty: 100,
                max_notional: u64::MAX / 4,
                max_open_orders: 10,
            },
        );
        e.config_credit(1, 1, 1_000_000);
        e
    }

    /// A long run with occasional faults keeps only the most recent ones, and counts them all.
    #[test]
    fn the_fault_list_keeps_the_most_recent_and_counts_all() {
        let key = SigningKey::from_slice(&[1; 32]).unwrap();
        let cfg = Config {
            n: 4,
            batch_max: 8,
            t_vc_ns: 20_000_000,
            max_skew_ns: 50_000_000,
            checkpoint_every: 25,
            retain_batches: u64::MAX,
        };
        let peers = vec![*key.verifying_key(); 4];
        let mut r = Replica::new(0, cfg, key, peers, engine());
        for _ in 0..FAULTS_KEPT + 10 {
            r.note_fault(ReplicaFault::CommitmentMismatch);
        }
        r.note_fault(ReplicaFault::BadProposal("last"));
        assert_eq!(r.faults_seen.len(), FAULTS_KEPT);
        assert_eq!(r.faults_total, FAULTS_KEPT as u64 + 11);
        assert_eq!(
            r.faults_seen.back(),
            Some(&ReplicaFault::BadProposal("last"))
        );
    }

    /// Regression from the Phase 5 soak (seed 0x5eed, ~70 virtual seconds, rotating
    /// partitions): a late Prepare vote completed the quorum after the leader had dropped its
    /// speculative batch, and `find_certified` panicked. The leader must broadcast the genuine QC
    /// without a body instead.
    #[test]
    fn late_prepare_quorum_after_spec_dropped_does_not_panic() {
        let keys: Vec<SigningKey> = (0..4u8)
            .map(|i| SigningKey::from_slice(&[i + 1; 32]).unwrap())
            .collect();
        let peers: Vec<_> = keys.iter().map(|k| *k.verifying_key()).collect();
        let cfg = || Config {
            n: 4,
            batch_max: 8,
            t_vc_ns: 20_000_000,
            max_skew_ns: 50_000_000,
            checkpoint_every: 25,
            retain_batches: u64::MAX,
        };
        let probe = Replica::new(0, cfg(), keys[0].clone(), peers.clone(), engine());
        let lid = probe.leader_of(0);
        let mut leader = Replica::new(lid, cfg(), keys[lid as usize].clone(), peers, engine());
        let req = Request {
            trader_handle: 1,
            nonce: 0,
            market_id: 0,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: 1_100,
            qty: 1,
            client_ref: 1,
            expires_at_ns: 30_000_000_000,
        };
        let ck = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        leader.submit(SignedRequest::sign(req, &ck));
        let mut out = Vec::new();
        let mut t = 1_000_000;
        while leader.spec.is_none() && t < 100_000_000 {
            leader.tick(t, &mut out);
            t += 1_000_000;
        }
        let header = leader
            .spec
            .as_ref()
            .expect("leader proposed")
            .header
            .clone();
        leader.revert_spec();
        out.clear();
        for i in (0..4u32).filter(|&i| i != lid).take(2) {
            let v = Vote::sign(Phase::Prepare, &header, i, &keys[i as usize]);
            leader.handle(t, i, Msg::Vote(v), &mut out);
        }
        assert!(out.iter().any(|(_, m)| matches!(m, Msg::PrepareQc(_))));
        assert!(!out.iter().any(|(_, m)| matches!(m, Msg::Propose { .. })));
    }
}
