//! Canonical request encoding (v2) and client signatures.
//!
//! v2 requests carry only an Ed25519 signature over the canonical bytes (Arch §6.3). v2 adds a
//! signed `expires_at_ns` to v1 (dg decision 2026-12-02, open item H-1): every request is unique
//! by (account, nonce, expiry, fields), the state machine refuses it once batch time passes the
//! expiry, and nodes can forget it after that. The circuit-friendly EdDSA key and second
//! signature arrive with Family 4 as request format v3.
//! The gateway normalizes FIX/WebSocket input to this encoding and never alters signed fields.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ff_types::{ColdSignatureSlot, ReorderSlot};
use sha2::{Digest, Sha256};

pub const REQUEST_FORMAT: u8 = 2;
pub const DOMAIN: &[u8] = b"ff-request/v2";
pub const ENCODED_LEN: usize = 1 + 4 + 8 + 4 + 1 + 1 + 1 + 8 + 8 + 8 + 8; // 52
/// Longest a request may stay valid, measured from the batch time that sequences it. Bounds how
/// long any node must remember a request to refuse its replay.
pub const MAX_TTL_NS: u64 = 60_000_000_000;

/// Why a request is outside its validity window at a given batch time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryError {
    /// Batch time is past `expires_at_ns`.
    Expired,
    /// `expires_at_ns` is further than `MAX_TTL_NS` beyond the batch time.
    TooFar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Buy = 0,
    Sell = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OrderType {
    Limit = 0,
    PostOnly = 1,
    Ioc = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    New = 0,
    Cancel = 1,
    Replace = 2,
    /// Withdraw `qty` of asset `price_ticks` from the trader's available balance to its
    /// settlement address on L1. Paid out when the covering proof window is accepted.
    Withdraw = 3,
}

impl Side {
    pub fn from_u8(v: u8) -> Option<Self> {
        [Self::Buy, Self::Sell].into_iter().find(|x| *x as u8 == v)
    }
}
impl OrderType {
    pub fn from_u8(v: u8) -> Option<Self> {
        [Self::Limit, Self::PostOnly, Self::Ioc]
            .into_iter()
            .find(|x| *x as u8 == v)
    }
}
impl Kind {
    pub fn from_u8(v: u8) -> Option<Self> {
        [Self::New, Self::Cancel, Self::Replace, Self::Withdraw]
            .into_iter()
            .find(|x| *x as u8 == v)
    }
}

/// A client request. Cancel and Replace name their target by `client_ref` (same trader).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub trader_handle: u32,
    pub nonce: u64,
    pub market_id: u32,
    pub side: Side,
    pub order_type: OrderType,
    pub kind: Kind,
    pub price_ticks: u64,
    pub qty: u64,
    pub client_ref: u64,
    /// Signed expiry (ns, same clock as batch time). Valid while `batch_time <= expires_at_ns`.
    pub expires_at_ns: u64,
}

impl Request {
    /// Deterministic validity check against a batch's time (never a local clock).
    pub fn check_expiry(&self, batch_time_ns: u64) -> Result<(), ExpiryError> {
        if batch_time_ns > self.expires_at_ns {
            Err(ExpiryError::Expired)
        } else if self.expires_at_ns - batch_time_ns > MAX_TTL_NS {
            Err(ExpiryError::TooFar)
        } else {
            Ok(())
        }
    }

    pub fn encode(&self) -> [u8; ENCODED_LEN] {
        let mut o = [0u8; ENCODED_LEN];
        let mut i = 0;
        let mut put = |b: &[u8]| {
            o[i..i + b.len()].copy_from_slice(b);
            i += b.len();
        };
        put(&[REQUEST_FORMAT]);
        put(&self.trader_handle.to_be_bytes());
        put(&self.nonce.to_be_bytes());
        put(&self.market_id.to_be_bytes());
        put(&[self.side as u8, self.order_type as u8, self.kind as u8]);
        put(&self.price_ticks.to_be_bytes());
        put(&self.qty.to_be_bytes());
        put(&self.client_ref.to_be_bytes());
        put(&self.expires_at_ns.to_be_bytes());
        o
    }

    /// Inverse of [`Request::encode`]: `None` unless `b` is exactly one v2 request with valid
    /// enum bytes.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != ENCODED_LEN || b[0] != REQUEST_FORMAT {
            return None;
        }
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().expect("4 bytes"));
        let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        Some(Self {
            trader_handle: u32_at(1),
            nonce: u64_at(5),
            market_id: u32_at(13),
            side: Side::from_u8(b[17])?,
            order_type: OrderType::from_u8(b[18])?,
            kind: Kind::from_u8(b[19])?,
            price_ticks: u64_at(20),
            qty: u64_at(28),
            client_ref: u64_at(36),
            expires_at_ns: u64_at(44),
        })
    }

    pub fn digest(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(DOMAIN)
            .chain_update(self.encode())
            .finalize()
            .into()
    }

    /// Hot image fields (everything except arrival time, cold index and state word), plus the
    /// expiry, which lives in the cold slot so the hot record stays one 64-byte line (D15).
    pub fn from_slot(s: &ReorderSlot, c: &ColdSignatureSlot) -> Option<Self> {
        Some(Self {
            trader_handle: s.trader_handle,
            nonce: s.nonce,
            market_id: s.market_id,
            side: Side::from_u8(s.side)?,
            order_type: OrderType::from_u8(s.order_type)?,
            kind: Kind::from_u8(s.kind)?,
            price_ticks: s.price_ticks,
            qty: s.qty,
            client_ref: s.client_ref,
            expires_at_ns: c.expires_at_ns,
        })
    }
}

/// A request with its signature material (the cold part).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedRequest {
    pub req: Request,
    pub pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedRequest {
    pub fn sign(req: Request, key: &SigningKey) -> Self {
        let sig = key.sign(&req.digest());
        Self {
            req,
            pubkey: key.verifying_key().to_bytes(),
            signature: sig.to_bytes(),
        }
    }
    pub fn cold(&self) -> ColdSignatureSlot {
        let d = self.req.digest();
        ColdSignatureSlot {
            pubkey: self.pubkey,
            expires_at_ns: self.req.expires_at_ns,
            digest_prefix: d[..24].try_into().expect("24 bytes"),
            signature: self.signature,
        }
    }

    /// Full verification: recomputes the digest from the hot fields (a cold slot's stored digest
    /// is never trusted), then checks the signature.
    pub fn verify(&self) -> bool {
        verify_parts(&self.req, &self.pubkey, &self.signature)
    }
}

pub fn verify_parts(req: &Request, pubkey: &[u8; 32], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    vk.verify_strict(&req.digest(), &Signature::from_bytes(sig))
        .is_ok()
}

/// Batch verification for verify workers. Returns true only if every signature is valid;
/// callers fall back to per-item checks to find the bad one.
pub fn verify_batch(items: &[(Request, [u8; 32], [u8; 64])]) -> bool {
    let digests: Vec<[u8; 32]> = items.iter().map(|x| x.0.digest()).collect();
    let msgs: Vec<&[u8]> = digests.iter().map(|d| d.as_slice()).collect();
    let sigs: Vec<Signature> = items.iter().map(|x| Signature::from_bytes(&x.2)).collect();
    let Ok(vks) = items
        .iter()
        .map(|x| VerifyingKey::from_bytes(&x.1))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    ed25519_dalek::verify_batch(&msgs, &sigs, &vks).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn req() -> Request {
        Request {
            trader_handle: 7,
            nonce: 1,
            market_id: 2,
            side: Side::Buy,
            order_type: OrderType::Limit,
            kind: Kind::New,
            price_ticks: 100,
            qty: 5,
            client_ref: 9,
            expires_at_ns: 1_000,
        }
    }
    #[test]
    fn sign_verify_and_tamper() {
        let k = SigningKey::generate(&mut rand_core::OsRng);
        let s = SignedRequest::sign(req(), &k);
        assert!(s.verify());
        let mut t = s;
        t.req.qty += 1;
        assert!(!t.verify(), "changing a signed field must invalidate");
        assert!(verify_batch(&[(s.req, s.pubkey, s.signature)]));
        assert!(!verify_batch(&[
            (s.req, s.pubkey, s.signature),
            (t.req, t.pubkey, t.signature)
        ]));
    }
    #[test]
    fn encoding_is_fixed() {
        let e = req().encode();
        assert_eq!(e.len(), 52);
        assert_eq!(e[0], REQUEST_FORMAT);
        assert_eq!(&e[1..5], &7u32.to_be_bytes());
        assert_eq!(&e[44..52], &1_000u64.to_be_bytes());
    }

    #[test]
    fn expiry_changes_the_digest_and_bounds_validity() {
        let a = req();
        let b = Request {
            expires_at_ns: 1_001,
            ..a
        };
        assert_ne!(
            a.digest(),
            b.digest(),
            "same intent, new expiry: a new request"
        );
        assert_eq!(a.check_expiry(1_000), Ok(()));
        assert_eq!(a.check_expiry(1_001), Err(ExpiryError::Expired));
        let far = Request {
            expires_at_ns: 10 + MAX_TTL_NS + 1,
            ..a
        };
        assert_eq!(far.check_expiry(10), Err(ExpiryError::TooFar));
        assert_eq!(far.check_expiry(11), Ok(()));
    }
}
