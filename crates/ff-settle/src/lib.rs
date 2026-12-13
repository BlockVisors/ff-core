//! Settlement-side native components that do not depend on the proof system (Arch §6.9–6.10,
//! Family 4). The step circuit, folding workers and compressor are gated on the independent
//! cryptographer's choices (A9) and are not built.
//!
//! * [`window`]: window controller (N_max with backlog raise, T_max, A_max).
//! * [`chains`]: deposit / withdrawal hash chains (C7) and forced-inclusion coverage.
//! * [`exit_tree`]: the exit tree clients cache for Exit Mode, and the exit nullifier.
//! * [`pi`]: window public inputs and the replica window certificate checked on L1.
//! * [`stitch`]: segmenting, boundary vectors and the merge tree, with a plug-in prover slot.
//!
//! Hashes here are keccak256 because the settlement contracts recompute them on an EVM chain.
//! Σ itself still comes from `ff-accum` with the placeholder hash until A9 picks the
//! arithmetic-friendly one.

pub mod abi;
pub mod chains;
pub mod eth;
pub mod exit_archive;
pub mod exit_tree;
pub mod pi;
pub mod stitch;
pub mod window;
