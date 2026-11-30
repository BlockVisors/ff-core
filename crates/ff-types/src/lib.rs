//! Canonical data contracts shared by every `ff-core` crate.
//!
//! * 64-byte single-cache-line records (invariant I4): [`ReorderSlot`], [`VerdictEntry`], [`DeltaRecord`].
//!   Sizes, alignment and offsets are asserted at compile time and in tests.
//! * Integer fixed-point types (I7). No `f32`/`f64` anywhere in this crate (workspace lint).
//! * [`Anchored`]: capture-anchored expiry, `t_exp = t_s + TTL` (I5), fail closed (I8).
//!
//! No `[TS]` value appears here. Layout ports `design-pitch-v1.1/p9-integration/rust/ff-bindings/src/layout.rs`.
#![no_std]

pub mod anchored;
pub mod fixed;
pub mod layout;

pub use anchored::{AnchorError, Anchored};
pub use fixed::{PriceTicks, Qty, ScoreQ, Q16, Q32};
pub use layout::*;
