/// Tree hash abstraction. Implementations must be pure and fixed-width.
pub trait TreeHasher: Clone {
    /// Identifier bound into Σ so roots from different hashes can never be confused.
    const ID: &'static [u8];
    fn leaf(&self, data: &[u8]) -> [u8; 32];
    fn node(&self, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32];
}

/// Domain-separated SHA-256. PLACEHOLDER until the cryptographer fixes the circuit hash (A9).
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha256Placeholder;

impl TreeHasher for Sha256Placeholder {
    const ID: &'static [u8] = b"sha256-placeholder/v0";
    fn leaf(&self, data: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update([0x00])
            .chain_update(data)
            .finalize()
            .into()
    }
    fn node(&self, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update([0x01])
            .chain_update(l)
            .chain_update(r)
            .finalize()
            .into()
    }
}
