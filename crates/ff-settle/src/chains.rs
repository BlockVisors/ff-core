//! Deposit and withdrawal hash chains (constraint C7) and the forced-inclusion coverage hash,
//! byte-identical to `contracts/src/Bridge.sol` and `SettlementVerifier.sol`.
//!
//! head_i = keccak256(tag ‖ head_{i-1} ‖ entry), tag 0x10 for deposits, 0x11 for withdrawals,
//! 0x12 for forced-inclusion coverage, 0x13 for registrations (which share the deposit chain and
//! its ids). All fields abi.encodePacked.

use crate::eth::{keccak, u256, Address};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub id: u64,
    pub account: Address,
    pub token: Address,
    pub domain: u32,
    pub amount: u128,
    /// Set for a registration entry (`Bridge.register`): `account` asks to be bound to an
    /// account handle. Token, domain and amount are zero then.
    pub register: Option<Registration>,
}

/// A registration on the deposit chain: the caller (`Deposit::account`, proven by L1 as the
/// sender) names the account handle it claims and carries the account's invite-key signature
/// over (sender, handle), which proves the operator invited this address to this account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub handle: u32,
    /// ed25519 signature (R ‖ S), passed to `Bridge.register` as two bytes32 words.
    pub sig: [u8; 64],
}

impl Deposit {
    /// A registration entry of the deposit chain.
    pub fn registration(id: u64, account: Address, handle: u32, sig: [u8; 64]) -> Self {
        Self {
            id,
            account,
            token: [0; 20],
            domain: 0,
            amount: 0,
            register: Some(Registration { handle, sig }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub account: Address,
    pub token: Address,
    pub domain: u32,
    pub amount: u128,
}

pub fn deposit_next(head: &[u8; 32], d: &Deposit) -> [u8; 32] {
    if let Some(r) = &d.register {
        return keccak(&[
            &[0x13],
            head,
            &d.id.to_be_bytes(),
            &d.account,
            &r.handle.to_be_bytes(),
            &r.sig,
        ]);
    }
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
