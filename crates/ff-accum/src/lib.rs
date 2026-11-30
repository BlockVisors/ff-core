//! Native state accumulator (Arch §6.9). Batch 2 material: internal only until filing receipts exist.
//!
//! Σ = H(accounts_root, orders_root, H(totals), H(params)).
//! * Accounts SMT: per account a header leaf (nonce + key hash) and per-asset balance leaves
//!   (available, locked), 64-bit each.
//! * Orders SMT: one leaf per resting order.
//! * Totals: per-asset sum of available + locked. Conservation is checked on every transition.
//!
//! The hash is behind [`TreeHasher`]. [`Sha256Placeholder`] is NOT the production hash: the
//! arithmetic-friendly (Poseidon-family) hash and its parameters are fixed with the independent
//! cryptographer (A9) and must be used identically here and in the circuit.

pub mod differential;
pub mod hasher;
pub mod smt;
pub mod state;

pub use hasher::{Sha256Placeholder, TreeHasher};
pub use smt::{Smt, UpdateWitness};
pub use state::{Accumulator, Transition, TransitionError, TransitionWitness};
