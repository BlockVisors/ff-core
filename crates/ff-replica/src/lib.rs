//! Neighborhood BFT replication (Arch §6.5, Family 2).
//!
//! Protocol (leader-based, PBFT/HotStuff family, n = 3f+1, quorum 2f+1, execute-then-agree):
//! 1. The leader of view v closes a batch, executes it speculatively and proposes a
//!    [`BatchHeader`] carrying `requests_hash`, the byte-oriented `result_commitment` and the
//!    arithmetic-chain `batch_chain_commitment` (D9), plus the ordered signed requests and the
//!    leader's verify-timeout marks.
//! 2. Followers check continuity, view, batch-time skew and state-machine version, re-verify
//!    every signature (D2), re-execute, recompute both commitments, and vote only on equality.
//! 3. 2f+1 matching votes form a prepare QC. Replicas lock on it and acknowledge; 2f+1
//!    acknowledgements form the commit certificate. Only then does `commit_idx` advance and the
//!    publisher release LOCALLY_FINAL receipts. (Two phases make a released batch survive any
//!    view change: every 2f+1 view-change set contains an honest replica holding its QC.)
//! 4. On leader timeout, equivocation or a commitment mismatch, replicas move to view v+1, revert
//!    the speculative batch from the undo journal, and the new leader resumes from the highest QC.
//! 5. Every C batches, 2f+1 replicas sign (batch_seq, state_root): a checkpoint. A lagging
//!    replica restores the checkpoint snapshot and replays the committed log.
//!
//! Window W = 1 batch in flight in this build (the plan allows 1–16).
//! `batch_chain_commitment` uses a SHA-256 chain as a placeholder until the Poseidon-family
//! permutation is fixed with the cryptographer (A9). Votes and QCs are secp256k1 ECDSA (OD-7).

pub mod attest;
pub mod bridge;
pub mod config;
pub mod gateway;
pub mod memo;
pub mod msg;
pub mod receipt;
pub mod replica;
pub mod sim;

pub use msg::*;
pub use replica::{Replica, ReplicaFault};
