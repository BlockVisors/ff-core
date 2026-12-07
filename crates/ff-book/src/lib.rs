//! Deterministic state machine (Arch §6.4).
//!
//! * Integer only, no clocks, no unordered iteration. All capacity is fixed at construction:
//!   order slab with 32-bit index links, per-market price-ladder windows with 64-bit occupancy
//!   bitmaps, an open-addressed (trader, client_ref) map, an accounts array.
//! * Price-time priority CLOB per market. Order types Limit, PostOnly, IOC; kinds New, Cancel,
//!   Replace. Self-trade prevention: cancel-newest. Fees in integer basis points, rounded up
//!   (toward the venue), charged on what each side receives.
//! * Sequenced risk is the authoritative hard-limit check: nonce, market status, price window and
//!   band, per-account order size / notional / open-order caps, balance sufficiency, kill switch.
//! * Every mutation first logs a 64-byte before-image [`DeltaRecord`] to the journal; results
//!   (REQUEST/FILL/REST/CANCEL/REJECT) go to the same ring. Records between `commit_idx` and
//!   `producer_idx` are the speculative undo journal (execute-then-agree).
//!
//! Phase 1 simplification: prices must sit inside the market's fixed ladder window; the outer
//! ordered tree with bounded recentering is a Phase 1 follow-up (out-of-window prices are rejected).

mod engine;
pub mod governed;
mod idmap;
pub mod journal;

pub use engine::Verdict;
pub use engine::{
    registration_message, AccountLimits, BridgeState, Engine, FillInfo, ImageError, MarketCfg,
    Outcome, ProvisionRefusal, Provisioned, RegisterRefusal, RejectReason, Status, ASSETS,
};
pub use journal::Journal;
