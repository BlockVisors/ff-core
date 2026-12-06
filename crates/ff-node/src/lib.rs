//! `ff-node`: one replica of a neighborhood as its own process (Arch §6.5).
//!
//! - [`codec`]: replica messages on the wire between nodes.
//! - [`net`]: authenticated peer links.
//! - [`node`]: configuration, the event loop that owns the replica, the governed-record feed
//!   loop, and a loopback API (submit a signed request, read status).
//!
//! Internal only. Runs on local machines and local Hardhat until the filing gate lifts.

pub mod codec;
pub mod net;
pub mod node;
