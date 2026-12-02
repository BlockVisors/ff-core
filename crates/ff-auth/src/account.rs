//! Account sessions for exit paths (H-2). The holder of an account's settlement key signs a
//! server challenge with EIP-191 (`personal_sign` over the 32-byte digest); the session then
//! grants that account's exit paths only.

use ff_settle::eth::{eip191, keccak, recover, Address};

pub const DOMAIN: &[u8] = b"ff-account-session/v1";

/// Digest the wallet signs. Binds the chain, the serving origin, the account, a single-use
/// nonce and the challenge expiry, so a signature cannot be replayed elsewhere or later.
pub fn challenge_digest(
    chain_id: u64,
    origin: &str,
    account: &Address,
    nonce: &[u8; 32],
    expires_s: u64,
) -> [u8; 32] {
    keccak(&[
        DOMAIN,
        &chain_id.to_be_bytes(),
        &(origin.len() as u32).to_be_bytes(),
        origin.as_bytes(),
        account,
        nonce,
        &expires_s.to_be_bytes(),
    ])
}

/// True when `sig` (65 bytes, r ‖ s ‖ v) over the challenge recovers to `account`.
pub fn verify(digest: &[u8; 32], sig: &[u8; 65], account: &Address) -> bool {
    recover(&eip191(digest), sig).is_some_and(|a| a == *account)
}
