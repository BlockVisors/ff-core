//! Attestor signatures (decision A9, locked): EIP-191 personal_sign over keccak256(payload) with a
//! secp256k1 key, RFC 6979 deterministic nonces. The registry recovers the signer with `ecrecover`
//! from keccak256("\x19Ethereum Signed Message:\n32" ‖ keccak256(payload)).

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

pub type Address = [u8; 20];

pub fn keccak256(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

/// keccak256(payload): the `payloadDigest` the registry stores.
pub fn payload_digest(payload: &[u8]) -> [u8; 32] {
    keccak256(payload)
}

/// The EIP-191 prehash each attestor signs.
pub fn eip191_digest(payload: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(b"\x19Ethereum Signed Message:\n32");
    h.update(payload_digest(payload));
    h.finalize().into()
}

pub fn address_of(vk: &VerifyingKey) -> Address {
    let p = vk.to_encoded_point(false);
    let h = keccak256(&p.as_bytes()[1..]);
    h[12..].try_into().expect("20 bytes")
}

/// Signing interface an HSM implements. Production keys never leave the HSM; only this trait
/// crosses the boundary.
pub trait AttestorKey: Send + Sync {
    fn address(&self) -> Address;
    /// 65-byte `r ‖ s ‖ v` with v ∈ {27, 28} over a 32-byte prehash.
    fn sign_prehash(&self, digest: &[u8; 32]) -> [u8; 65];
}

/// Software stand-in for an HSM (lab and CI only). Same interface, same RFC 6979 output.
pub struct SoftHsm(SigningKey);

impl SoftHsm {
    pub fn from_secret(secret: &[u8; 32]) -> Option<Self> {
        SigningKey::from_bytes(secret.into()).ok().map(Self)
    }
}

impl AttestorKey for SoftHsm {
    fn address(&self) -> Address {
        address_of(self.0.verifying_key())
    }
    fn sign_prehash(&self, digest: &[u8; 32]) -> [u8; 65] {
        let (sig, rid): (Signature, RecoveryId) = self
            .0
            .sign_prehash_recoverable(digest)
            .expect("32-byte prehash");
        // Low-s form, as Ethereum requires; k256 already normalizes.
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + rid.to_byte();
        out
    }
}

/// `ecrecover` equivalent. `None` for malformed or high-s signatures (the registry rejects those).
pub fn recover(digest: &[u8; 32], sig: &[u8; 65]) -> Option<Address> {
    let s = Signature::from_slice(&sig[..64]).ok()?;
    if s.normalize_s().is_some() {
        return None;
    }
    let v = sig[64].checked_sub(27)?;
    let rid = RecoveryId::from_byte(v)?;
    VerifyingKey::recover_from_prehash(digest, &s, rid)
        .ok()
        .map(|vk| address_of(&vk))
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_address_and_recover_roundtrip() {
        // Private key 1 has the well-known address 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf.
        let mut sk = [0u8; 32];
        sk[31] = 1;
        let k = SoftHsm::from_secret(&sk).unwrap();
        assert_eq!(
            hex(&k.address()),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        let d = eip191_digest(b"payload");
        let sig = k.sign_prehash(&d);
        assert_eq!(recover(&d, &sig), Some(k.address()));
        // Deterministic (RFC 6979).
        assert_eq!(sig, k.sign_prehash(&d));
        let mut other = d;
        other[0] ^= 1;
        assert_ne!(recover(&other, &sig), Some(k.address()));
    }

    #[test]
    fn keccak_matches_known_vector() {
        assert_eq!(
            hex(&keccak256(b"")),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }
}
