//! Client SDK (Arch §6.12, Phase 5). Internal only: no publication before the filing receipts
//! exist (§11.2). The TypeScript SDK in `sdk/ts` implements the same encodings and is checked
//! against `sdk/golden/vectors.json`, which this crate's tests generate.
//!
//! * [`orders`]: build and sign order requests exactly as ingress verifies them.
//! * [`finality`]: what a client may do with a receipt at each finality level.
//! * [`window`]: check that 2f+1 neighborhood replicas signed a window's public inputs.
//! * [`exit`]: assemble and check an Exit Mode claim against a cached exit root.

pub mod orders {
    pub use ff_wire::{Kind, OrderType, Request, Side, SignedRequest};

    /// Sign with the client's ed25519 key. Keys may also live in an HSM/KMS: sign
    /// [`Request::digest`] there and assemble the [`SignedRequest`] from the parts.
    pub fn sign(req: Request, key: &ed25519_dalek::SigningKey) -> SignedRequest {
        SignedRequest::sign(req, key)
    }
}

pub mod finality {
    pub use ff_replica::receipt::{Finality, FinalityReceipt};

    /// Fills may be shown and traded against once LOCALLY_FINAL (2f+1 quorum commit).
    pub fn tradable(r: &FinalityReceipt) -> bool {
        matches!(r.finality, Finality::LocallyFinal | Finality::GloballyFinal)
    }

    /// Withdrawals and cross-domain transfers stay locked until GLOBALLY_FINAL (A11).
    pub fn withdrawal_unlocked(r: &FinalityReceipt) -> bool {
        r.finality == Finality::GloballyFinal && r.global.is_some()
    }
}

pub mod window {
    pub use ff_settle::pi::{verify_cert, CertError, PublicInputs};
}

pub mod exit {
    use ff_settle::eth::Address;
    pub use ff_settle::exit_tree::{leaf, node, nullifier, verify, ExitEntry, ExitTree};

    /// Everything `SettlementVerifier.exitWithdraw` needs, checked locally first.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ExitClaim {
        pub entry: ExitEntry,
        pub proof: Vec<[u8; 32]>,
        pub exit_root: [u8; 32],
        pub exit_epoch: u64,
        /// The contract recomputes this on-chain; clients use it to check whether the claim
        /// was already made.
        pub nullifier: [u8; 32],
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ClaimError {
        NotInTree,
        ProofMismatch,
    }

    /// Build a claim from the client's cached copy of the last accepted exit tree.
    pub fn claim(
        tree: &ExitTree,
        account: &Address,
        token: &Address,
        domain: u32,
        exit_epoch: u64,
    ) -> Result<ExitClaim, ClaimError> {
        let idx = tree
            .find(account, token, domain)
            .ok_or(ClaimError::NotInTree)?;
        let entry = tree.entries[idx];
        let proof = tree.proof(idx);
        let root = tree.root();
        if !verify(&root, leaf(&entry), &proof) {
            return Err(ClaimError::ProofMismatch);
        }
        Ok(ExitClaim {
            nullifier: nullifier(account, token, domain, exit_epoch),
            entry,
            proof,
            exit_root: root,
            exit_epoch,
        })
    }
}
