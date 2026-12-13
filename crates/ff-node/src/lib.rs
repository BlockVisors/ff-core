//! `ff-node`: one replica of a neighborhood as its own process (Arch §6.5).
//!
//! - [`codec`]: replica messages on the wire between nodes.
//! - [`net`]: authenticated peer links.
//! - [`store`]: committed batches and checkpoint certificates on disk, replayed on restart.
//! - [`driver`]: closes proof windows, gathers their certificates and submits them to L1.
//! - [`node`]: configuration, the event loop that owns the replica, the governed-record feed
//!   loop, and a loopback API (submit a signed request, read status).
//!
//! Internal only. Runs on local machines and local Hardhat until the filing gate lifts.

pub mod codec;
pub mod driver;
pub mod net;
pub mod node;
pub mod store;
pub mod timing;
