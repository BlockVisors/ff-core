//! Proof-window public inputs and the window certificate (the L1-verifiable QC).
//!
//! `pi_hash` binds every public input of a window. The prover's proof attests to it, and at the
//! window close each replica signs EIP-191(pi_hash) with its secp256k1 key, after checking that
//! `batch_chain_commitment` equals the chain value of the last batch in its own committed log and
//! that Σ, the exit root and the chain heads match its native accumulator. The verifier accepts
//! a window only with ≥ 2f+1 such signatures from the current NeighborhoodRegistry epoch.
//! Field order and widths match `SettlementVerifier.piHash` exactly.

use crate::eth::{eip191, keccak, recover, sign_recoverable, u256, Address};
use k256::ecdsa::SigningKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    pub chain_id: u64,
    pub verifier: Address,
    pub window_id: u64,
    pub first_batch_seq: u64,
    pub last_batch_seq: u64,
    pub sigma_prev: [u8; 32],
    pub sigma_next: [u8; 32],
    pub batch_chain_commitment: [u8; 32],
    pub deposit_chain_head: [u8; 32],
    pub withdrawal_chain_head: [u8; 32],
    pub exit_root: [u8; 32],
    pub domain_totals: Vec<u128>,
    /// Coverage hash of the forced-inclusion entries this window processed (FIFO prefix).
    pub forced_covered: [u8; 32],
    pub forced_processed: u64,
}

impl PublicInputs {
    pub fn totals_hash(&self) -> [u8; 32] {
        let parts: Vec<[u8; 32]> = self.domain_totals.iter().map(|t| u256(*t)).collect();
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        keccak(&refs)
    }

    pub fn hash(&self) -> [u8; 32] {
        let th = self.totals_hash();
        keccak(&[
            b"ff-window-pi/v1",
            &u256(self.chain_id as u128),
            &self.verifier,
            &self.window_id.to_be_bytes(),
            &self.first_batch_seq.to_be_bytes(),
            &self.last_batch_seq.to_be_bytes(),
            &self.sigma_prev,
            &self.sigma_next,
            &self.batch_chain_commitment,
            &self.deposit_chain_head,
            &self.withdrawal_chain_head,
            &self.exit_root,
            &th,
            &self.forced_covered,
            &self.forced_processed.to_be_bytes(),
        ])
    }
}

/// A replica's signature over a window. 65 bytes, v ∈ {27, 28}.
pub fn sign_window(key: &SigningKey, pi: &PublicInputs) -> [u8; 65] {
    sign_recoverable(key, &eip191(&pi.hash()))
}

#[derive(Debug, PartialEq, Eq)]
pub enum CertError {
    BadSignature(usize),
    NotMember(Address),
    Duplicate(Address),
    QuorumNotMet { got: usize, need: usize },
}

/// Mirror of the verifier's QC check: distinct members of the epoch, at least 2f+1.
pub fn verify_cert(
    pi: &PublicInputs,
    sigs: &[[u8; 65]],
    members: &[Address],
    f: usize,
) -> Result<usize, CertError> {
    let d = eip191(&pi.hash());
    let mut seen: Vec<Address> = Vec::new();
    for (i, s) in sigs.iter().enumerate() {
        let a = recover(&d, s).ok_or(CertError::BadSignature(i))?;
        if !members.contains(&a) {
            return Err(CertError::NotMember(a));
        }
        if seen.contains(&a) {
            return Err(CertError::Duplicate(a));
        }
        seen.push(a);
    }
    let need = 2 * f + 1;
    if seen.len() < need {
        return Err(CertError::QuorumNotMet {
            got: seen.len(),
            need,
        });
    }
    Ok(seen.len())
}
