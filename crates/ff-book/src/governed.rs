//! Book configuration changes approved in the control plane (Arch §6.12): the record the
//! replicas carry, and its digest, byte-identical to `ff_control::governance::proposal_digest`
//! for `ProposalKind::ProvisionAccount` (checked by a test in ff-control).

use crate::engine::AccountLimits;
use sha2::{Digest, Sha256};

/// `ProposalKind::ProvisionAccount`'s tag in the proposal encoding.
pub const PROVISION_ACCOUNT_TAG: u8 = 8;

/// Provision account `account` (of `tenant`) with `limits` and an invite key: the account
/// exists from the activation batch, and its owner binds their L1 address by registering with
/// a signature from the invite key. The key is public; the owner holds its private half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountProvision {
    pub tenant: u32,
    pub account: u32,
    pub limits: AccountLimits,
    pub invite_key: [u8; 32],
}

impl AccountProvision {
    /// The proposal-kind bytes (tag, then fields big-endian).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(PROVISION_ACCOUNT_TAG);
        out.extend(self.tenant.to_be_bytes());
        out.extend(self.account.to_be_bytes());
        out.extend(self.limits.max_order_qty.to_be_bytes());
        out.extend(self.limits.max_notional.to_be_bytes());
        out.extend(self.limits.max_open_orders.to_be_bytes());
        out.extend(self.invite_key);
    }
}

/// The digest ops keys sign for proposal `id` activating at `activate_at_batch`.
pub fn proposal_digest(id: u64, activate_at_batch: u64, p: &AccountProvision) -> [u8; 32] {
    let mut b = b"ff-config-proposal/v1".to_vec();
    b.extend(id.to_be_bytes());
    b.extend(activate_at_batch.to_be_bytes());
    p.encode(&mut b);
    Sha256::digest(&b).into()
}
