//! Minimal Ethereum encoding helpers (keccak256, abi.encodePacked pieces, EIP-191 recover).

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

pub type Address = [u8; 20];

pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// uint256 big-endian from a u128.
pub fn u256(x: u128) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[16..].copy_from_slice(&x.to_be_bytes());
    o
}

pub fn address_of(vk: &VerifyingKey) -> Address {
    let p = vk.to_encoded_point(false);
    keccak(&[&p.as_bytes()[1..]])[12..].try_into().expect("20")
}

/// EIP-191 personal_sign prehash of a 32-byte message.
pub fn eip191(msg32: &[u8; 32]) -> [u8; 32] {
    keccak(&[b"\x19Ethereum Signed Message:\n32", msg32])
}

pub fn sign_recoverable(key: &SigningKey, prehash: &[u8; 32]) -> [u8; 65] {
    let (sig, rid): (Signature, RecoveryId) =
        key.sign_prehash_recoverable(prehash).expect("prehash");
    let mut o = [0u8; 65];
    o[..64].copy_from_slice(&sig.to_bytes());
    o[64] = 27 + rid.to_byte();
    o
}

pub fn recover(prehash: &[u8; 32], sig: &[u8; 65]) -> Option<Address> {
    let s = Signature::from_slice(&sig[..64]).ok()?;
    if s.normalize_s().is_some() {
        return None;
    }
    let rid = RecoveryId::from_byte(sig[64].checked_sub(27)?)?;
    VerifyingKey::recover_from_prehash(prehash, &s, rid)
        .ok()
        .map(|v| address_of(&v))
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
