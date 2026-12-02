//! Deposit and withdrawal hash chains (constraint C7) and the forced-inclusion coverage hash,
//! byte-identical to `contracts/src/Bridge.sol` and `SettlementVerifier.sol`.
//!
//! head_i = keccak256(tag ‖ head_{i-1} ‖ entry), tag 0x10 for deposits, 0x11 for withdrawals,
//! 0x12 for forced-inclusion coverage. All fields abi.encodePacked.

use crate::eth::{keccak, u256, Address};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub id: u64,
    pub account: Address,
    pub token: Address,
    pub domain: u32,
    pub amount: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub account: Address,
    pub token: Address,
    pub domain: u32,
    pub amount: u128,
}

pub fn deposit_next(head: &[u8; 32], d: &Deposit) -> [u8; 32] {
    keccak(&[
        &[0x10],
        head,
        &d.id.to_be_bytes(),
        &d.account,
        &d.token,
        &d.domain.to_be_bytes(),
        &u256(d.amount),
    ])
}

pub fn withdrawal_next(head: &[u8; 32], w: &Withdrawal) -> [u8; 32] {
    keccak(&[
        &[0x11],
        head,
        &w.account,
        &w.token,
        &w.domain.to_be_bytes(),
        &u256(w.amount),
    ])
}

/// Per-entry verdict a window reports for a covered forced entry (bound into the chain; the
/// contract refunds the bond for APPLIED and retains it for INVALID).
pub const FORCED_APPLIED: u8 = 0;
pub const FORCED_INVALID: u8 = 1;

pub fn forced_next(head: &[u8; 32], digest: &[u8; 32], verdict: u8) -> [u8; 32] {
    keccak(&[&[0x12], head, digest, &[verdict]])
}

pub fn fold<T>(start: [u8; 32], xs: &[T], f: impl Fn(&[u8; 32], &T) -> [u8; 32]) -> [u8; 32] {
    xs.iter().fold(start, |h, x| f(&h, x))
}
