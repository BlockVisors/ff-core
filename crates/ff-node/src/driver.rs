//! The window driver: the node that submits proof windows closes them, gathers each window's
//! certificate from its peers over the encrypted links, and hands the signed window to the L1
//! submitter. One node per neighborhood runs it; every node with a settlement key answers.
//!
//! Windows close on the [`WindowController`]'s rules (request count, time, or the age of a
//! forced entry or withdrawal waiting in the window). They go to L1 one at a time, in id order:
//! the next window is proposed only once the one before it is accepted. A window is proposed
//! from this node's own records, signed by this node, then by peers until 2f+1 distinct keys
//! have signed; the verifier checks the keys against the registry.
//!
//! Failover: other nodes may run the driver on standby (`takeover_after_ms`). A standby reads
//! the verifier every 500 ms and takes over once L1 has not moved for that long while this
//! node has committed batches past the verifier's last one. Two active submitters cannot
//! settle a window twice: the verifier takes each window id once, and a submitter whose
//! window reverts reads L1 again and carries on from what it holds.
//!
//! Local Hardhat only until the filing gate lifts: the submitter refuses any other chain.

use crate::codec::Wire;
use ff_replica::attest::{Refusal, WindowProposal};
use ff_replica::Replica;
use ff_settle::eth::{eip191, recover, Address};
use ff_settle::window::{ClosedWindow, WindowController, WindowParams};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// How often a window still short of signatures is asked for again.
const ASK_EVERY_NS: u64 = 250_000_000;
/// How long after a failed submission the window is tried again.
const RETRY_NS: u64 = 1_000_000_000;
/// How often a standby reads the verifier.
pub const CHECK_EVERY_NS: u64 = 500_000_000;

/// What the driver reports in node status.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsStatus {
    /// Whether this node is submitting (a standby is not until it takes over).
    pub active: bool,
    /// Times this node took over from a silent submitter.
    pub takeovers: u64,
    /// Times this node re-read L1 after a window of its own reverted.
    pub resyncs: u64,
    /// The verifier's last window when the driver started, once read.
    pub started_after: Option<u64>,
    /// Windows closed, and accepted on L1, since start.
    pub closed: u64,
    pub submitted: u64,
    /// The last window accepted on L1: its id, last batch and gas.
    pub last_window_id: u64,
    pub last_batch_seq: u64,
    pub last_gas_used: u64,
    /// Signatures held for the window being certified.
    pub signatures: u64,
    /// Failed proposals or submissions, and the last reason.
    pub errors: u64,
    pub last_error: Option<String>,
}

/// Work for the submitter task.
pub enum Job {
    /// Read the verifier's last window (and check the chain is the local one).
    Init,
    /// A standby's periodic read of the verifier's last window.
    Check,
    Submit {
        window_id: u64,
        calldata: Vec<u8>,
    },
}

/// What the submitter task reports back.
pub enum JobResult {
    Init(Result<(u64, u64), String>),
    Checked(Result<(u64, u64), String>),
    Submitted {
        window_id: u64,
        result: Result<ff_l1_watch::Submitted, String>,
    },
}

struct Certifying {
    proposal: WindowProposal,
    pi_hash: [u8; 32],
    sigs: Vec<(Address, [u8; 65])>,
    asked_ns: u64,
}

pub struct Driver {
    params: WindowParams,
    wc: Option<WindowController>,
    /// Last committed batch the controller has seen.
    fed_to: u64,
    closed: VecDeque<ClosedWindow>,
    certifying: Option<Certifying>,
    /// A submission is out; nothing else is proposed until it returns.
    in_flight: bool,
    /// No proposal before this time (after a failure).
    wait_until_ns: u64,
    quorum: usize,
    /// Standby: take over after L1 has not moved for this long. `None`: active from start.
    takeover_ns: Option<u64>,
    /// Standby: the verifier's last (window, batch) seen, and when it last changed.
    seen: Option<((u64, u64), u64)>,
    pub status: WindowsStatus,
}

impl Driver {
    pub fn new(params: WindowParams, n: usize, takeover_ns: Option<u64>) -> Self {
        Self {
            takeover_ns,
            seen: None,
            params,
            wc: None,
            fed_to: 0,
            closed: VecDeque::new(),
            certifying: None,
            in_flight: false,
            wait_until_ns: 0,
            quorum: 2 * ((n - 1) / 3) + 1,
            status: WindowsStatus {
                active: takeover_ns.is_none(),
                ..WindowsStatus::default()
            },
        }
    }

    /// Forgets every window in progress and reads L1 again (after a window of ours reverted:
    /// another submitter got there first, or a lost receipt hid our own success).
    fn resync(&mut self) {
        self.wc = None;
        self.closed.clear();
        self.certifying = None;
        self.in_flight = false;
        self.status.resyncs += 1;
    }

    /// A standby's read of the verifier. Returns whether this node took over.
    fn on_check(&mut self, last: (u64, u64), committed: u64, now_ns: u64) -> bool {
        let Some(takeover) = self.takeover_ns else {
            return false;
        };
        match self.seen {
            Some((prev, _)) if prev == last => {}
            _ => self.seen = Some((last, now_ns)),
        }
        let (_, since) = self.seen.expect("set above");
        self.status.last_window_id = last.0;
        self.status.last_batch_seq = last.1;
        if committed > last.1 && now_ns.saturating_sub(since) >= takeover {
            self.status.active = true;
            self.status.takeovers += 1;
            self.on_init(last.0, last.1);
            return true;
        }
        false
    }

    /// Whether this node is submitting.
    pub fn active(&self) -> bool {
        self.status.active
    }

    /// The verifier's last window: the next window starts after its last batch.
    pub fn on_init(&mut self, last_window_id: u64, last_batch_seq: u64) {
        self.wc =
            Some(WindowController::new(self.params, last_window_id + 1).expect("checked by load"));
        self.fed_to = last_batch_seq;
        self.status.started_after = Some(last_window_id);
        self.status.last_window_id = last_window_id;
        self.status.last_batch_seq = last_batch_seq;
    }

    fn error(&mut self, e: String, now_ns: u64) {
        self.status.errors += 1;
        self.status.last_error = Some(e);
        self.wait_until_ns = now_ns + RETRY_NS;
    }

    /// Feeds newly committed batches to the controller and checks its timers, then moves the
    /// oldest closed window along: propose, gather signatures, hand to the submitter.
    pub fn step(
        &mut self,
        replica: &mut Replica,
        now_ns: u64,
        asks: &mut Vec<Wire>,
        jobs: &mut Vec<Job>,
    ) {
        let Some(wc) = self.wc.as_mut() else {
            return;
        };
        while self.fed_to < replica.committed_seq() {
            self.fed_to += 1;
            let (transitions, waiting) = replica.batch(self.fed_to).map_or((0, false), |b| {
                let body = &b.1;
                let withdraws = body
                    .requests
                    .iter()
                    .any(|r| r.req.kind == ff_wire::Kind::Withdraw);
                (
                    (body.requests.len() + body.deposits.len() + body.forced.len()) as u64,
                    withdraws || !body.forced.is_empty(),
                )
            });
            if let Some(c) = wc.on_batch(
                self.fed_to,
                transitions,
                now_ns,
                waiting.then_some(now_ns),
                0,
            ) {
                self.closed.push_back(c);
                self.status.closed += 1;
            }
        }
        if let Some(c) = wc.on_tick(now_ns) {
            self.closed.push_back(c);
            self.status.closed += 1;
        }
        if self.in_flight || now_ns < self.wait_until_ns {
            return;
        }
        if self.certifying.is_none() {
            let Some(c) = self.closed.front().copied() else {
                return;
            };
            let proposal =
                match replica.propose_window(c.window_id, c.first_batch_seq, c.last_batch_seq) {
                    Ok(p) => p,
                    Err(Refusal::NotYet) => return,
                    Err(e) => return self.error(format!("proposal refused: {e:?}"), now_ns),
                };
            let mut sigs = Vec::new();
            let pi_hash = proposal.pi.hash();
            match replica.attest_window(&proposal.pi) {
                Ok(sig) => {
                    if let Some(a) = recover(&eip191(&pi_hash), &sig) {
                        sigs.push((a, sig));
                    }
                }
                Err(e) => return self.error(format!("own signature refused: {e:?}"), now_ns),
            }
            asks.push(Wire::WindowAsk(Box::new(proposal.pi.clone())));
            self.certifying = Some(Certifying {
                proposal,
                pi_hash,
                sigs,
                asked_ns: now_ns,
            });
        }
        let c = self.certifying.as_mut().expect("set above");
        self.status.signatures = c.sigs.len() as u64;
        if c.sigs.len() >= self.quorum {
            let c = self.certifying.take().expect("set");
            let p = &c.proposal;
            let sigs: Vec<[u8; 65]> = c.sigs.iter().map(|s| s.1).collect();
            let calldata = ff_settle::abi::submit_proof_calldata(
                &p.pi,
                &p.forced_verdicts,
                &ff_settle::abi::local_dev_proof(&c.pi_hash),
                &sigs,
                &p.withdrawals,
            );
            jobs.push(Job::Submit {
                window_id: p.pi.window_id,
                calldata,
            });
            self.in_flight = true;
        } else if now_ns.saturating_sub(c.asked_ns) >= ASK_EVERY_NS {
            asks.push(Wire::WindowAsk(Box::new(c.proposal.pi.clone())));
            c.asked_ns = now_ns;
        }
    }

    /// A peer's signature over the window being certified. Anything else is ignored, as is a
    /// second signature from the same key.
    pub fn on_sig(&mut self, window_id: u64, pi_hash: [u8; 32], sig: [u8; 65]) {
        let Some(c) = self.certifying.as_mut() else {
            return;
        };
        if c.proposal.pi.window_id != window_id || c.pi_hash != pi_hash {
            return;
        }
        let Some(a) = recover(&eip191(&pi_hash), &sig) else {
            return;
        };
        if !c.sigs.iter().any(|(x, _)| *x == a) {
            c.sigs.push((a, sig));
        }
    }

    pub fn on_result(&mut self, r: JobResult, committed: u64, now_ns: u64) {
        match r {
            JobResult::Checked(Ok(last)) => {
                if !self.status.active {
                    self.on_check(last, committed, now_ns);
                }
            }
            JobResult::Checked(Err(e)) => {
                self.status.errors += 1;
                self.status.last_error = Some(format!("reading the verifier: {e}"));
            }
            JobResult::Init(Ok((id, last))) => {
                if !self.started() {
                    self.on_init(id, last);
                }
            }
            JobResult::Init(Err(e)) => self.error(format!("reading the verifier: {e}"), now_ns),
            JobResult::Submitted { window_id, result } => {
                self.in_flight = false;
                match result {
                    Ok(s) => {
                        let c = self.closed.pop_front().expect("the window submitted");
                        debug_assert_eq!(c.window_id, window_id);
                        self.status.submitted += 1;
                        self.status.last_window_id = window_id;
                        self.status.last_batch_seq = c.last_batch_seq;
                        self.status.last_gas_used = s.gas_used;
                        self.status.signatures = 0;
                    }
                    Err(e) => {
                        let reverted = e.contains("reverted");
                        self.error(format!("window {window_id}: {e}"), now_ns);
                        if reverted {
                            self.resync();
                        }
                    }
                }
            }
        }
    }

    /// Whether the verifier's last window is known yet (the submitter retries until it is).
    pub fn started(&self) -> bool {
        self.wc.is_some()
    }
}

/// Settings for the node that submits windows.
#[derive(Clone, Debug, Deserialize)]
pub struct SubmitSettings {
    pub rpc_url: String,
    /// The L1 account the window transactions come from; the L1 node holds its key.
    pub from: String,
    #[serde(default)]
    pub allow_http_loopback: bool,
    /// A window closes after this many transitions (requests, deposit-chain entries and forced
    /// entries) ...
    pub n_max: u64,
    /// ... or this long after it opened ...
    pub t_max_ms: u64,
    /// ... or once a forced entry or withdrawal in it has waited this long.
    pub a_max_ms: u64,
    /// Standby: take over once L1 has not moved for this long while batches wait. Unset: this
    /// node submits from start.
    #[serde(default)]
    pub takeover_after_ms: Option<u64>,
    /// The verifier's T_force: the two bounds above must stay well below it.
    pub t_force_ms: u64,
}

impl SubmitSettings {
    pub fn params(&self) -> WindowParams {
        WindowParams {
            n_max: self.n_max,
            n_max_backlogged: self.n_max,
            backlog_bound: u64::MAX,
            t_max_ns: self.t_max_ms.saturating_mul(1_000_000),
            a_max_ns: self.a_max_ms.saturating_mul(1_000_000),
            t_force_ns: self.t_force_ms.saturating_mul(1_000_000),
        }
    }
}

/// The submitter task: reads the verifier at start (retrying), then sends windows in order.
pub async fn submit_loop(
    mut s: ff_l1_watch::Submitter,
    mut jobs: tokio::sync::mpsc::Receiver<Job>,
    results: tokio::sync::mpsc::Sender<JobResult>,
) {
    while let Some(j) = jobs.recv().await {
        let r = match j {
            Job::Init | Job::Check => {
                let r = async {
                    s.check_local_chain().await?;
                    s.last_window().await
                }
                .await
                .map_err(|e| format!("{e:?}"));
                if matches!(j, Job::Init) {
                    JobResult::Init(r)
                } else {
                    JobResult::Checked(r)
                }
            }
            Job::Submit {
                window_id,
                calldata,
            } => JobResult::Submitted {
                window_id,
                result: s.submit(&calldata).await.map_err(|e| format!("{e:?}")),
            },
        };
        if results.send(r).await.is_err() {
            return;
        }
    }
}
