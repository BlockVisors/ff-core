//! Binary encoding of replica messages between nodes (`ff-peer/v1`).
//!
//! Every integer is big-endian and every list carries a `u32` count. Decoding is strict: an
//! unknown tag, a bad enum byte, a count the remaining bytes cannot hold, or trailing bytes
//! refuse the whole frame. Nothing is trusted because it decoded: the replica checks every
//! signature and recomputes every batch itself, as it does for messages in the simulator.

use ff_book::governed::AccountProvision;
use ff_book::AccountLimits;
use ff_replica::bridge::{ForcedEntry, ForcedItem};
use ff_replica::config::SignedBookConfig;
use ff_replica::{BatchBody, BatchHeader, CheckpointVote, Msg, Phase, Qc, Vote};
use ff_settle::chains::{Deposit, Registration};
use ff_wire::{Request, SignedRequest, ENCODED_LEN};

/// Largest frame a node sends or reads (a checkpoint carries the whole book image).
pub const MAX_FRAME: usize = 64 << 20;
/// Longest fault reason carried.
pub const MAX_REASON: usize = 1024;
/// Longest signature carried in a vote (k256 compact signatures are 64 bytes).
pub const MAX_SIG: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    BadTag(u8),
    BadValue(&'static str),
    TooLong(&'static str),
    Trailing(usize),
}

const SIGNED_REQUEST_LEN: usize = ENCODED_LEN + 32 + 64;

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend(v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend(v.to_be_bytes());
    }
    fn u128(&mut self, v: u128) {
        self.0.extend(v.to_be_bytes());
    }
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn len(&mut self, n: usize) {
        self.u32(u32::try_from(n).expect("list fits u32"));
    }
    fn bytes(&mut self, b: &[u8]) {
        self.len(b.len());
        self.raw(b);
    }
    fn header(&mut self, h: &BatchHeader) {
        self.u64(h.epoch);
        self.u64(h.batch_seq);
        self.raw(&h.prev_header_hash);
        self.u64(h.first_seq_no);
        self.u32(h.request_count);
        self.u64(h.batch_time_ns);
        self.u32(h.state_machine_version);
        self.raw(&h.requests_hash);
        self.raw(&h.result_commitment);
        self.raw(&h.batch_chain_commitment);
        self.len(h.neighbor_refs.len());
        for r in &h.neighbor_refs {
            self.raw(r);
        }
    }
    fn request(&mut self, r: &SignedRequest) {
        self.raw(&r.req.encode());
        self.raw(&r.pubkey);
        self.raw(&r.signature);
    }
    fn deposit(&mut self, d: &Deposit) {
        self.u64(d.id);
        self.raw(&d.account);
        self.raw(&d.token);
        self.u32(d.domain);
        self.u128(d.amount);
        match &d.register {
            None => self.u8(0),
            Some(r) => {
                self.u8(1);
                self.u32(r.handle);
                self.raw(&r.sig);
            }
        }
    }
    fn forced(&mut self, f: &ForcedItem) {
        self.u64(f.entry.index);
        self.raw(&f.entry.digest);
        self.u8(f.entry.kind);
        self.u64(f.entry.queued_at_ns);
        match &f.request {
            None => self.u8(0),
            Some(r) => {
                self.u8(1);
                self.request(r);
            }
        }
        self.u8(f.verdict);
    }
    fn config(&mut self, c: &SignedBookConfig) {
        self.u64(c.proposal_id);
        self.u64(c.activate_at_batch);
        self.u32(c.provision.tenant);
        self.u32(c.provision.account);
        self.u64(c.provision.limits.max_order_qty);
        self.u64(c.provision.limits.max_notional);
        self.u32(c.provision.limits.max_open_orders);
        self.raw(&c.provision.invite_key);
        self.len(c.signatures.len());
        for (k, s) in &c.signatures {
            self.u8(*k);
            self.raw(s);
        }
    }
    fn body(&mut self, b: &BatchBody) {
        self.len(b.requests.len());
        for r in &b.requests {
            self.request(r);
        }
        self.len(b.skipped.len());
        for s in &b.skipped {
            self.u8(u8::from(*s));
        }
        self.len(b.deposits.len());
        for d in &b.deposits {
            self.deposit(d);
        }
        self.len(b.forced.len());
        for f in &b.forced {
            self.forced(f);
        }
        self.len(b.config.len());
        for c in &b.config {
            self.config(c);
        }
    }
    fn vote(&mut self, v: &Vote) {
        self.u8(v.phase as u8);
        self.u64(v.epoch);
        self.u64(v.batch_seq);
        self.raw(&v.header_hash);
        self.raw(&v.result_commitment);
        self.raw(&v.batch_chain_commitment);
        self.u32(v.voter);
        self.bytes(&v.sig);
    }
    fn qc(&mut self, q: &Qc) {
        self.u8(q.phase as u8);
        self.u64(q.epoch);
        self.u64(q.batch_seq);
        self.raw(&q.header_hash);
        self.len(q.votes.len());
        for v in &q.votes {
            self.vote(v);
        }
    }
    fn batch(&mut self, (h, b, q): &(BatchHeader, BatchBody, Qc)) {
        self.header(h);
        self.body(b);
        self.qc(q);
    }
}

/// Encodes one message.
pub fn encode(m: &Msg) -> Vec<u8> {
    let mut w = W(Vec::new());
    match m {
        Msg::Propose { header, body } => {
            w.u8(0);
            w.header(header);
            w.body(body);
        }
        Msg::Vote(v) => {
            w.u8(1);
            w.vote(v);
        }
        Msg::PrepareQc(q) => {
            w.u8(2);
            w.qc(q);
        }
        Msg::CommitQc(q) => {
            w.u8(3);
            w.qc(q);
        }
        Msg::Fault {
            from,
            epoch,
            batch_seq,
            reason,
        } => {
            w.u8(4);
            w.u32(*from);
            w.u64(*epoch);
            w.u64(*batch_seq);
            let r = reason.as_bytes();
            let mut end = r.len().min(MAX_REASON);
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            w.bytes(&r[..end]);
        }
        Msg::ViewChange {
            from,
            new_epoch,
            locked,
            committed_seq,
        } => {
            w.u8(5);
            w.u32(*from);
            w.u64(*new_epoch);
            match locked {
                None => w.u8(0),
                Some(l) => {
                    w.u8(1);
                    w.qc(&l.0);
                    w.header(&l.1);
                    w.body(&l.2);
                }
            }
            w.u64(*committed_seq);
        }
        Msg::NewView { epoch, high_qc } => {
            w.u8(6);
            w.u64(*epoch);
            match high_qc {
                None => w.u8(0),
                Some(q) => {
                    w.u8(1);
                    w.qc(q);
                }
            }
        }
        Msg::Checkpoint(c) => {
            w.u8(7);
            w.u64(c.batch_seq);
            w.raw(&c.state_root);
            w.u32(c.voter);
            w.bytes(&c.sig);
        }
        Msg::SyncRequest { from, have_seq } => {
            w.u8(8);
            w.u32(*from);
            w.u64(*have_seq);
        }
        Msg::SyncResponse { batches } => {
            w.u8(9);
            w.len(batches.len());
            for b in batches {
                w.batch(b);
            }
        }
        Msg::Forward { from, requests } => {
            w.u8(TAG_FORWARD);
            w.u32(*from);
            w.len(requests.len());
            for r in requests {
                w.request(r);
            }
        }
    }
    w.0
}

/// Splits a sync response so no frame passes [`MAX_FRAME`]: a lagging node gets the batches in
/// order over several frames and applies each as it arrives. Other messages pass unchanged.
pub fn split_for_send(m: Msg) -> Vec<Msg> {
    const PER_FRAME: usize = 64;
    match m {
        Msg::SyncResponse { batches } if batches.len() > PER_FRAME => batches
            .chunks(PER_FRAME)
            .map(|c| Msg::SyncResponse {
                batches: c.to_vec(),
            })
            .collect(),
        m => vec![m],
    }
}

struct R<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.b.len() - self.i < n {
            return Err(CodecError::Truncated);
        }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    fn u128(&mut self) -> Result<u128, CodecError> {
        Ok(u128::from_be_bytes(self.arr()?))
    }
    fn flag(&mut self, what: &'static str) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError::BadValue(what)),
        }
    }
    /// A list count, refused when the remaining bytes cannot hold that many items of at least
    /// `min_item` bytes (so a forged count never drives a large allocation).
    fn count(&mut self, min_item: usize, what: &'static str) -> Result<usize, CodecError> {
        let n = self.u32()? as usize;
        if n.saturating_mul(min_item.max(1)) > self.b.len() - self.i {
            return Err(CodecError::TooLong(what));
        }
        Ok(n)
    }
    fn bytes(&mut self, max: usize, what: &'static str) -> Result<Vec<u8>, CodecError> {
        let n = self.count(1, what)?;
        if n > max {
            return Err(CodecError::TooLong(what));
        }
        Ok(self.take(n)?.to_vec())
    }
    fn phase(&mut self) -> Result<Phase, CodecError> {
        match self.u8()? {
            0 => Ok(Phase::Prepare),
            1 => Ok(Phase::Commit),
            _ => Err(CodecError::BadValue("phase")),
        }
    }
    fn header(&mut self) -> Result<BatchHeader, CodecError> {
        Ok(BatchHeader {
            epoch: self.u64()?,
            batch_seq: self.u64()?,
            prev_header_hash: self.arr()?,
            first_seq_no: self.u64()?,
            request_count: self.u32()?,
            batch_time_ns: self.u64()?,
            state_machine_version: self.u32()?,
            requests_hash: self.arr()?,
            result_commitment: self.arr()?,
            batch_chain_commitment: self.arr()?,
            neighbor_refs: {
                let n = self.count(32, "neighbor_refs")?;
                (0..n).map(|_| self.arr()).collect::<Result<_, _>>()?
            },
        })
    }
    fn request(&mut self) -> Result<SignedRequest, CodecError> {
        let req =
            Request::decode(self.take(ENCODED_LEN)?).ok_or(CodecError::BadValue("request"))?;
        Ok(SignedRequest {
            req,
            pubkey: self.arr()?,
            signature: self.arr()?,
        })
    }
    fn deposit(&mut self) -> Result<Deposit, CodecError> {
        Ok(Deposit {
            id: self.u64()?,
            account: self.arr()?,
            token: self.arr()?,
            domain: self.u32()?,
            amount: self.u128()?,
            register: if self.flag("registration")? {
                Some(Registration {
                    handle: self.u32()?,
                    sig: self.arr()?,
                })
            } else {
                None
            },
        })
    }
    fn forced(&mut self) -> Result<ForcedItem, CodecError> {
        Ok(ForcedItem {
            entry: ForcedEntry {
                index: self.u64()?,
                digest: self.arr()?,
                kind: self.u8()?,
                queued_at_ns: self.u64()?,
            },
            request: if self.flag("forced request")? {
                Some(self.request()?)
            } else {
                None
            },
            verdict: self.u8()?,
        })
    }
    fn config(&mut self) -> Result<SignedBookConfig, CodecError> {
        Ok(SignedBookConfig {
            proposal_id: self.u64()?,
            activate_at_batch: self.u64()?,
            provision: AccountProvision {
                tenant: self.u32()?,
                account: self.u32()?,
                limits: AccountLimits {
                    max_order_qty: self.u64()?,
                    max_notional: self.u64()?,
                    max_open_orders: self.u32()?,
                },
                invite_key: self.arr()?,
            },
            signatures: {
                let n = self.count(65, "config signatures")?;
                (0..n)
                    .map(|_| Ok((self.u8()?, self.arr()?)))
                    .collect::<Result<_, CodecError>>()?
            },
        })
    }
    fn body(&mut self) -> Result<BatchBody, CodecError> {
        let n = self.count(SIGNED_REQUEST_LEN, "requests")?;
        let requests = (0..n).map(|_| self.request()).collect::<Result<_, _>>()?;
        let n = self.count(1, "skipped")?;
        let skipped = (0..n)
            .map(|_| self.flag("skipped"))
            .collect::<Result<_, _>>()?;
        let n = self.count(69, "deposits")?;
        let deposits = (0..n).map(|_| self.deposit()).collect::<Result<_, _>>()?;
        let n = self.count(51, "forced")?;
        let forced = (0..n).map(|_| self.forced()).collect::<Result<_, _>>()?;
        let n = self.count(80, "config")?;
        let config = (0..n).map(|_| self.config()).collect::<Result<_, _>>()?;
        Ok(BatchBody {
            requests,
            skipped,
            deposits,
            forced,
            config,
        })
    }
    fn vote(&mut self) -> Result<Vote, CodecError> {
        Ok(Vote {
            phase: self.phase()?,
            epoch: self.u64()?,
            batch_seq: self.u64()?,
            header_hash: self.arr()?,
            result_commitment: self.arr()?,
            batch_chain_commitment: self.arr()?,
            voter: self.u32()?,
            sig: self.bytes(MAX_SIG, "vote signature")?,
        })
    }
    fn qc(&mut self) -> Result<Qc, CodecError> {
        Ok(Qc {
            phase: self.phase()?,
            epoch: self.u64()?,
            batch_seq: self.u64()?,
            header_hash: self.arr()?,
            votes: {
                let n = self.count(121, "qc votes")?;
                (0..n).map(|_| self.vote()).collect::<Result<_, _>>()?
            },
        })
    }
}

/// Decodes one message; refuses anything but exactly one well-formed message.
pub fn decode(b: &[u8]) -> Result<Msg, CodecError> {
    if b.len() > MAX_FRAME {
        return Err(CodecError::TooLong("frame"));
    }
    let mut r = R { b, i: 0 };
    let m = match r.u8()? {
        0 => Msg::Propose {
            header: r.header()?,
            body: r.body()?,
        },
        1 => Msg::Vote(r.vote()?),
        2 => Msg::PrepareQc(r.qc()?),
        3 => Msg::CommitQc(r.qc()?),
        4 => Msg::Fault {
            from: r.u32()?,
            epoch: r.u64()?,
            batch_seq: r.u64()?,
            reason: String::from_utf8(r.bytes(MAX_REASON, "fault reason")?)
                .map_err(|_| CodecError::BadValue("fault reason"))?,
        },
        5 => Msg::ViewChange {
            from: r.u32()?,
            new_epoch: r.u64()?,
            locked: if r.flag("locked")? {
                Some((r.qc()?, r.header()?, r.body()?))
            } else {
                None
            },
            committed_seq: r.u64()?,
        },
        6 => Msg::NewView {
            epoch: r.u64()?,
            high_qc: if r.flag("high qc")? {
                Some(r.qc()?)
            } else {
                None
            },
        },
        7 => Msg::Checkpoint(CheckpointVote {
            batch_seq: r.u64()?,
            state_root: r.arr()?,
            voter: r.u32()?,
            sig: r.bytes(MAX_SIG, "checkpoint signature")?,
        }),
        8 => Msg::SyncRequest {
            from: r.u32()?,
            have_seq: r.u64()?,
        },
        9 => Msg::SyncResponse {
            batches: {
                let n = r.count(245, "batches")?;
                (0..n)
                    .map(|_| Ok((r.header()?, r.body()?, r.qc()?)))
                    .collect::<Result<_, CodecError>>()?
            },
        },
        TAG_FORWARD => Msg::Forward {
            from: r.u32()?,
            requests: {
                let n = r.count(SIGNED_REQUEST_LEN, "forwarded requests")?;
                if n > ff_replica::replica::FORWARD_MAX {
                    return Err(CodecError::TooLong("forwarded requests"));
                }
                (0..n)
                    .map(|_| r.request())
                    .collect::<Result<_, CodecError>>()?
            },
        },
        t => return Err(CodecError::BadTag(t)),
    };
    if r.i != b.len() {
        return Err(CodecError::Trailing(b.len() - r.i));
    }
    Ok(m)
}

/// What travels on a peer link: a replica message, a whole checkpoint for a peer too far
/// behind to catch up from the log (tag 10, [`ff_replica::replica::Checkpoint::encode`]), or
/// the window certificate exchange: a proof window's public inputs, asking the peer to sign
/// (tag 11), and a peer's signature over one (tag 12).
// Replica messages are the hot path; only the rare checkpoint is boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum Wire {
    Msg(Msg),
    Checkpoint(Box<ff_replica::replica::Checkpoint>),
    WindowAsk(Box<ff_settle::pi::PublicInputs>),
    WindowSig {
        window_id: u64,
        pi_hash: [u8; 32],
        sig: [u8; 65],
    },
}

// One tag space for every frame: message tags (0..=9, and TAG_FORWARD) and the wire-only
// tags below must never overlap, or a frame decodes as the wrong kind and the link closes.
const TAG_FORWARD: u8 = 13;
const TAG_CHECKPOINT: u8 = 10;
const TAG_WINDOW_ASK: u8 = 11;
const TAG_WINDOW_SIG: u8 = 12;
/// Domains a window's totals may list: far above any deployment, low enough to bound a frame.
const MAX_DOMAINS: usize = 256;

fn encode_pi(w: &mut W, p: &ff_settle::pi::PublicInputs) {
    w.u64(p.chain_id);
    w.raw(&p.verifier);
    w.u64(p.window_id);
    w.u64(p.first_batch_seq);
    w.u64(p.last_batch_seq);
    for h in [
        &p.sigma_prev,
        &p.sigma_next,
        &p.batch_chain_commitment,
        &p.deposit_chain_head,
        &p.withdrawal_chain_head,
        &p.exit_root,
        &p.forced_covered,
    ] {
        w.raw(h);
    }
    w.u64(p.forced_processed);
    w.len(p.domain_totals.len());
    for t in &p.domain_totals {
        w.u128(*t);
    }
}

fn decode_pi(r: &mut R) -> Result<ff_settle::pi::PublicInputs, CodecError> {
    let chain_id = r.u64()?;
    let verifier = r.arr()?;
    let window_id = r.u64()?;
    let first_batch_seq = r.u64()?;
    let last_batch_seq = r.u64()?;
    let sigma_prev = r.arr()?;
    let sigma_next = r.arr()?;
    let batch_chain_commitment = r.arr()?;
    let deposit_chain_head = r.arr()?;
    let withdrawal_chain_head = r.arr()?;
    let exit_root = r.arr()?;
    let forced_covered = r.arr()?;
    let forced_processed = r.u64()?;
    let n = r.count(16, "domain totals")?;
    if n > MAX_DOMAINS {
        return Err(CodecError::TooLong("domain totals"));
    }
    let domain_totals = (0..n).map(|_| r.u128()).collect::<Result<_, _>>()?;
    Ok(ff_settle::pi::PublicInputs {
        chain_id,
        verifier,
        window_id,
        first_batch_seq,
        last_batch_seq,
        sigma_prev,
        sigma_next,
        batch_chain_commitment,
        deposit_chain_head,
        withdrawal_chain_head,
        exit_root,
        domain_totals,
        forced_covered,
        forced_processed,
    })
}

pub fn encode_wire(w: &Wire) -> Vec<u8> {
    match w {
        Wire::Msg(m) => encode(m),
        Wire::Checkpoint(c) => {
            let mut v = vec![TAG_CHECKPOINT];
            v.extend(c.encode());
            v
        }
        Wire::WindowAsk(p) => {
            let mut w = W(vec![TAG_WINDOW_ASK]);
            encode_pi(&mut w, p);
            w.0
        }
        Wire::WindowSig {
            window_id,
            pi_hash,
            sig,
        } => {
            let mut w = W(vec![TAG_WINDOW_SIG]);
            w.u64(*window_id);
            w.raw(pi_hash);
            w.raw(sig);
            w.0
        }
    }
}

pub fn decode_wire(b: &[u8]) -> Result<Wire, CodecError> {
    if b.first() == Some(&TAG_CHECKPOINT) {
        if b.len() > MAX_FRAME {
            return Err(CodecError::TooLong("frame"));
        }
        return ff_replica::replica::Checkpoint::decode(&b[1..])
            .map(|c| Wire::Checkpoint(Box::new(c)))
            .map_err(|_| CodecError::BadValue("checkpoint"));
    }
    if let Some(&t @ (TAG_WINDOW_ASK | TAG_WINDOW_SIG)) = b.first() {
        if b.len() > MAX_FRAME {
            return Err(CodecError::TooLong("frame"));
        }
        let mut r = R { b, i: 1 };
        let w = if t == TAG_WINDOW_ASK {
            Wire::WindowAsk(Box::new(decode_pi(&mut r)?))
        } else {
            Wire::WindowSig {
                window_id: r.u64()?,
                pi_hash: r.arr()?,
                sig: r.arr()?,
            }
        };
        if r.i != b.len() {
            return Err(CodecError::Trailing(b.len() - r.i));
        }
        return Ok(w);
    }
    decode(b).map(Wire::Msg)
}

/// A replica's safety state ([`ff_replica::replica::SafetyState`]) as bytes, for the node's
/// `safety.log` records.
pub fn encode_safety(s: &ff_replica::replica::SafetyState) -> Vec<u8> {
    let mut w = W(SAFETY_MAGIC.to_vec());
    w.u64(s.epoch);
    w.len(s.signed.len());
    for (p, e, q, h) in &s.signed {
        w.u8(*p);
        w.u64(*e);
        w.u64(*q);
        w.raw(h);
    }
    match &s.locked {
        None => w.u8(0),
        Some(l) => {
            w.u8(1);
            w.qc(&l.0);
            w.header(&l.1);
            w.body(&l.2);
        }
    }
    match &s.proposed {
        None => w.u8(0),
        Some((h, b)) => {
            w.u8(1);
            w.header(h);
            w.body(b);
        }
    }
    w.0
}

/// `v2` adds the leader's last proposal; a `v1` record (written before it) still reads, as one
/// with no proposal.
const SAFETY_MAGIC: &[u8] = b"ff-safety/v2";
const SAFETY_MAGIC_V1: &[u8] = b"ff-safety/v1";

pub fn decode_safety(b: &[u8]) -> Result<ff_replica::replica::SafetyState, CodecError> {
    let v2 = b.starts_with(SAFETY_MAGIC);
    if !v2 && !b.starts_with(SAFETY_MAGIC_V1) {
        return Err(CodecError::BadValue("safety magic"));
    }
    let mut r = R {
        b,
        i: SAFETY_MAGIC.len(),
    };
    let epoch = r.u64()?;
    let n = r.count(49, "signed")?;
    let mut signed = Vec::with_capacity(n);
    for _ in 0..n {
        signed.push((r.u8()?, r.u64()?, r.u64()?, r.arr()?));
    }
    let locked = if r.flag("locked")? {
        Some((r.qc()?, r.header()?, r.body()?))
    } else {
        None
    };
    let proposed = if v2 && r.flag("proposed")? {
        Some((r.header()?, r.body()?))
    } else {
        None
    };
    if r.i != b.len() {
        return Err(CodecError::Trailing(b.len() - r.i));
    }
    Ok(ff_replica::replica::SafetyState {
        epoch,
        signed,
        locked,
        proposed,
    })
}
