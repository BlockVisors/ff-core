//! Account sessions for exit paths (H-2). The holder of an account's settlement key signs a
//! server challenge as EIP-712 typed data (`eth_signTypedData_v4`), so the wallet shows the
//! action, origin, account and expiry in words rather than a hex digest (A-6). The session then
//! grants that account's exit paths only.
//!
//! ```text
//! EIP712Domain(string name,string version,uint256 chainId)
//!   name = "Future Flash", version = "1"
//! AccountSession(string action,string origin,address account,bytes32 nonce,uint64 expires)
//!   action = "Open an exit-path session"
//! ```

use ff_settle::eth::{keccak, recover, Address};

pub const DOMAIN_NAME: &str = "Future Flash";
pub const DOMAIN_VERSION: &str = "1";
/// Constant text the wallet shows as the first field, so the prompt says what it is for.
pub const ACTION: &str = "Open an exit-path session";

pub const DOMAIN_TYPE: &str = "EIP712Domain(string name,string version,uint256 chainId)";
pub const SESSION_TYPE: &str =
    "AccountSession(string action,string origin,address account,bytes32 nonce,uint64 expires)";

fn word_u64(x: u64) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[24..].copy_from_slice(&x.to_be_bytes());
    o
}

fn word_address(a: &Address) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[12..].copy_from_slice(a);
    o
}

/// EIP-712 domain separator for `chain_id`.
pub fn domain_separator(chain_id: u64) -> [u8; 32] {
    keccak(&[
        &keccak(&[DOMAIN_TYPE.as_bytes()]),
        &keccak(&[DOMAIN_NAME.as_bytes()]),
        &keccak(&[DOMAIN_VERSION.as_bytes()]),
        &word_u64(chain_id),
    ])
}

/// EIP-712 `hashStruct` of the session message.
pub fn struct_hash(origin: &str, account: &Address, nonce: &[u8; 32], expires_s: u64) -> [u8; 32] {
    keccak(&[
        &keccak(&[SESSION_TYPE.as_bytes()]),
        &keccak(&[ACTION.as_bytes()]),
        &keccak(&[origin.as_bytes()]),
        &word_address(account),
        nonce,
        &word_u64(expires_s),
    ])
}

/// Digest the wallet signs: `keccak(0x19 0x01 ‖ domainSeparator ‖ hashStruct)`. Binds the
/// chain, the serving origin, the account, a single-use nonce and the challenge expiry, so a
/// signature cannot be replayed elsewhere or later.
pub fn challenge_digest(
    chain_id: u64,
    origin: &str,
    account: &Address,
    nonce: &[u8; 32],
    expires_s: u64,
) -> [u8; 32] {
    keccak(&[
        b"\x19\x01",
        &domain_separator(chain_id),
        &struct_hash(origin, account, nonce, expires_s),
    ])
}

/// True when `sig` (65 bytes, r ‖ s ‖ v) over the typed-data digest recovers to `account`.
/// Accepts v as 27/28 or 0/1, since wallets return either.
pub fn verify(digest: &[u8; 32], sig: &[u8; 65], account: &Address) -> bool {
    let mut s = *sig;
    if s[64] < 2 {
        s[64] += 27;
    }
    recover(digest, &s).is_some_and(|a| a == *account)
}
