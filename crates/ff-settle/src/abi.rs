//! Solidity ABI encoding for the one call a node makes on the verifier: `submitProof`. Only
//! what that call needs (words, bytes, arrays, tuples); the contract decodes it, and the Hardhat
//! tests check that the verifier accepts what this builds.

use crate::chains::Withdrawal;
use crate::eth::{keccak, u256};
use crate::pi::PublicInputs;

/// An ABI value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tok {
    /// Any static 32-byte value (uintN, bytes32, address), already left-padded.
    Word([u8; 32]),
    /// `bytes`.
    Bytes(Vec<u8>),
    /// `T[]`.
    Array(Vec<Tok>),
    /// A struct.
    Tuple(Vec<Tok>),
}

impl Tok {
    fn dynamic(&self) -> bool {
        match self {
            Tok::Word(_) => false,
            Tok::Bytes(_) | Tok::Array(_) => true,
            Tok::Tuple(xs) => xs.iter().any(Tok::dynamic),
        }
    }

    /// Bytes this value takes in its parent's head.
    fn head_len(&self) -> usize {
        match self {
            Tok::Tuple(xs) if !self.dynamic() => xs.iter().map(Tok::head_len).sum(),
            _ => 32,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Tok::Word(w) => out.extend_from_slice(w),
            Tok::Bytes(b) => {
                out.extend_from_slice(&u256(b.len() as u128));
                out.extend_from_slice(b);
                out.resize(out.len() + (32 - b.len() % 32) % 32, 0);
            }
            Tok::Array(xs) => {
                out.extend_from_slice(&u256(xs.len() as u128));
                out.extend(encode_seq(xs));
            }
            Tok::Tuple(xs) => out.extend(encode_seq(xs)),
        }
    }
}

/// A sequence (a tuple's fields, an array's items or a call's arguments): heads, then the tails
/// of the dynamic values, each head holding its tail's offset from the sequence start.
pub fn encode_seq(xs: &[Tok]) -> Vec<u8> {
    let heads: usize = xs.iter().map(Tok::head_len).sum();
    let mut head = Vec::with_capacity(heads);
    let mut tail = Vec::new();
    for x in xs {
        if x.dynamic() {
            head.extend_from_slice(&u256((heads + tail.len()) as u128));
            x.encode_into(&mut tail);
        } else {
            x.encode_into(&mut head);
        }
    }
    head.extend(tail);
    head
}

pub fn word_u64(x: u64) -> Tok {
    Tok::Word(u256(u128::from(x)))
}

pub fn word_address(a: &[u8; 20]) -> Tok {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    Tok::Word(w)
}

pub const SUBMIT_PROOF: &str = "submitProof((uint64,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint256[],uint64,bytes,bytes[],uint64,uint64,bytes),(address,address,uint32,uint256)[])";

/// Calldata for `SettlementVerifier.submitProof(s, withdrawals)`.
pub fn submit_proof_calldata(
    pi: &PublicInputs,
    forced_verdicts: &[u8],
    proof: &[u8],
    sigs: &[[u8; 65]],
    withdrawals: &[Withdrawal],
) -> Vec<u8> {
    let s = Tok::Tuple(vec![
        word_u64(pi.window_id),
        Tok::Word(pi.sigma_prev),
        Tok::Word(pi.sigma_next),
        Tok::Word(pi.batch_chain_commitment),
        Tok::Word(pi.deposit_chain_head),
        Tok::Word(pi.withdrawal_chain_head),
        Tok::Word(pi.exit_root),
        Tok::Array(
            pi.domain_totals
                .iter()
                .map(|t| Tok::Word(u256(*t)))
                .collect(),
        ),
        word_u64(pi.forced_processed),
        Tok::Bytes(proof.to_vec()),
        Tok::Array(sigs.iter().map(|s| Tok::Bytes(s.to_vec())).collect()),
        word_u64(pi.first_batch_seq),
        word_u64(pi.last_batch_seq),
        Tok::Bytes(forced_verdicts.to_vec()),
    ]);
    let ws = Tok::Array(
        withdrawals
            .iter()
            .map(|w| {
                Tok::Tuple(vec![
                    word_address(&w.account),
                    word_address(&w.token),
                    Tok::Word(u256(u128::from(w.domain))),
                    Tok::Word(u256(w.amount)),
                ])
            })
            .collect(),
    );
    let mut out = keccak(&[SUBMIT_PROOF.as_bytes()])[..4].to_vec();
    out.extend(encode_seq(&[s, ws]));
    out
}

/// The proof `LocalDevProofVerifier` accepts: keccak256("ff-dev-proof/v1" ‖ pi_hash). NOT A
/// PROOF. That contract refuses to deploy or verify on any chain but the local one (31337).
pub fn local_dev_proof(pi_hash: &[u8; 32]) -> [u8; 32] {
    keccak(&[b"ff-dev-proof/v1", pi_hash])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The Solidity docs' example: f(uint256,uint32[],bytes10,bytes) with
    /// (0x123, [0x456, 0x789], "1234567890", "Hello, world!").
    #[test]
    fn matches_the_solidity_docs_example() {
        let mut b10 = [0u8; 32];
        b10[..10].copy_from_slice(b"1234567890");
        let args = [
            Tok::Word(u256(0x123)),
            Tok::Array(vec![Tok::Word(u256(0x456)), Tok::Word(u256(0x789))]),
            Tok::Word(b10),
            Tok::Bytes(b"Hello, world!".to_vec()),
        ];
        let want = concat!(
            "0000000000000000000000000000000000000000000000000000000000000123",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "3132333435363738393000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000000000000000000000000000000000e0",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000456",
            "0000000000000000000000000000000000000000000000000000000000000789",
            "000000000000000000000000000000000000000000000000000000000000000d",
            "48656c6c6f2c20776f726c642100000000000000000000000000000000000000",
        );
        assert_eq!(hex(&encode_seq(&args)), want);
    }

    /// A static tuple sits inline in its parent's head; an array of them is dynamic.
    #[test]
    fn static_tuples_are_inline() {
        let t = Tok::Tuple(vec![Tok::Word(u256(1)), Tok::Word(u256(2))]);
        let e = encode_seq(&[t.clone(), Tok::Array(vec![t])]);
        let words: Vec<u128> = e
            .chunks(32)
            .map(|c| u128::from_be_bytes(c[16..].try_into().unwrap()))
            .collect();
        assert_eq!(words, vec![1, 2, 96, 1, 1, 2]);
    }
}
