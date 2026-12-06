//! Governed configuration changes (Arch §6.12, App. A.1): every console change is a proposal,
//! approved by 2 of 3 ops keys, turned into a signed config record and activated at a stated
//! batch boundary through the replicated config path. Nothing is applied directly.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Family 1 threshold profiles. Each names a pre-approved sealed `[TS]` bundle; the values never
/// leave the sealed store, so the console only ever sees the profile name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ThresholdProfile {
    Conservative,
    Standard,
    Strict,
}

impl ThresholdProfile {
    pub fn bundle_name(self) -> &'static str {
        match self {
            Self::Conservative => "f1-profile/conservative",
            Self::Standard => "f1-profile/standard",
            Self::Strict => "f1-profile/strict",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum QuarantineDisposition {
    Drop,
    DelayReinspect,
    ShadowExecute,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum ProposalKind {
    Family1Enable {
        tenant: u32,
        on: bool,
    },
    Family1Profile {
        tenant: u32,
        profile: ThresholdProfile,
    },
    Family1Disposition {
        tenant: u32,
        disposition: QuarantineDisposition,
    },
    ModuleUpgrade {
        tenant: u32,
        market: u32,
        #[serde(serialize_with = "crate::hex32")]
        module_hash: [u8; 32],
        account: u32,
    },
    ModuleRemove {
        tenant: u32,
        market: u32,
    },
    /// Turn the withdrawal scope on or off for one API key (off by default, Arch §6.12).
    WithdrawScope {
        tenant: u32,
        key_id: u64,
        enable: bool,
    },
    /// Family 3 parameters. Always refused while Family 3 is in shadow mode.
    Family3Params {
        tenant: u32,
    },
    /// Create book account `account` with these limits and an invite key (ed25519 public key).
    /// Its owner binds their L1 address by registering with a signature from the invite key's
    /// private half, which the operator hands over off-chain and never enters the console.
    ProvisionAccount {
        tenant: u32,
        account: u32,
        max_order_qty: u64,
        max_notional: u64,
        max_open_orders: u32,
        #[serde(serialize_with = "crate::hex32")]
        invite_key: [u8; 32],
    },
}

impl ProposalKind {
    pub fn tenant(&self) -> u32 {
        match self {
            Self::Family1Enable { tenant, .. }
            | Self::Family1Profile { tenant, .. }
            | Self::Family1Disposition { tenant, .. }
            | Self::ModuleUpgrade { tenant, .. }
            | Self::ModuleRemove { tenant, .. }
            | Self::WithdrawScope { tenant, .. }
            | Self::Family3Params { tenant }
            | Self::ProvisionAccount { tenant, .. } => *tenant,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Family1Enable { tenant, on } => {
                out.push(1);
                out.extend(tenant.to_be_bytes());
                out.push(u8::from(*on));
            }
            Self::Family1Profile { tenant, profile } => {
                out.push(2);
                out.extend(tenant.to_be_bytes());
                out.push(*profile as u8);
            }
            Self::Family1Disposition {
                tenant,
                disposition,
            } => {
                out.push(3);
                out.extend(tenant.to_be_bytes());
                out.push(*disposition as u8);
            }
            Self::ModuleUpgrade {
                tenant,
                market,
                module_hash,
                account,
            } => {
                out.push(4);
                out.extend(tenant.to_be_bytes());
                out.extend(market.to_be_bytes());
                out.extend(module_hash);
                out.extend(account.to_be_bytes());
            }
            Self::ModuleRemove { tenant, market } => {
                out.push(5);
                out.extend(tenant.to_be_bytes());
                out.extend(market.to_be_bytes());
            }
            Self::WithdrawScope {
                tenant,
                key_id,
                enable,
            } => {
                out.push(6);
                out.extend(tenant.to_be_bytes());
                out.extend(key_id.to_be_bytes());
                out.push(u8::from(*enable));
            }
            Self::Family3Params { tenant } => {
                out.push(7);
                out.extend(tenant.to_be_bytes());
            }
            Self::ProvisionAccount { .. } => {
                self.book_provision()
                    .expect("a provisioning kind")
                    .encode(out);
            }
        }
    }

    /// The book's form of a `ProvisionAccount` (whose encoding the replicas hash).
    pub fn book_provision(&self) -> Option<ff_book::governed::AccountProvision> {
        match *self {
            Self::ProvisionAccount {
                tenant,
                account,
                max_order_qty,
                max_notional,
                max_open_orders,
                invite_key,
            } => Some(ff_book::governed::AccountProvision {
                tenant,
                account,
                limits: ff_book::AccountLimits {
                    max_order_qty,
                    max_notional,
                    max_open_orders,
                },
                invite_key,
            }),
            _ => None,
        }
    }
}

/// The bytes ops keys sign. Binds the proposal id, the activation batch and the change itself.
pub fn proposal_digest(id: u64, activate_at_batch: u64, kind: &ProposalKind) -> [u8; 32] {
    let mut b = b"ff-config-proposal/v1".to_vec();
    b.extend(id.to_be_bytes());
    b.extend(activate_at_batch.to_be_bytes());
    kind.encode(&mut b);
    Sha256::digest(&b).into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ProposalStatus {
    Pending,
    Approved,
    Active,
    Rejected,
    /// The activation batch passed before the proposal reached its approval threshold.
    Expired,
}

#[derive(Clone, Debug, Serialize)]
pub struct Approval {
    pub ops_key_index: u8,
    pub approver: String,
    #[serde(serialize_with = "crate::hex64")]
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, Serialize)]
pub struct Proposal {
    pub id: u64,
    pub kind: ProposalKind,
    pub proposer: String,
    pub activate_at_batch: u64,
    pub status: ProposalStatus,
    pub approvals: Vec<Approval>,
    pub created_ns: u64,
}

impl Proposal {
    pub fn digest(&self) -> [u8; 32] {
        proposal_digest(self.id, self.activate_at_batch, &self.kind)
    }
}

/// What replicas receive through the replicated config path: the change, its activation batch
/// and at least `threshold` distinct ops-key signatures.
#[derive(Clone, Debug, Serialize)]
pub struct SignedConfig {
    pub proposal_id: u64,
    pub kind: ProposalKind,
    pub activate_at_batch: u64,
    pub signatures: Vec<(u8, Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedConfigError {
    BelowThreshold,
    DuplicateKey,
    UnknownKey,
    BadSignature,
}

/// Replica-side check of a signed config before it is scheduled.
pub fn verify_signed_config(
    c: &SignedConfig,
    ops_keys: &[VerifyingKey],
    threshold: usize,
) -> Result<(), SignedConfigError> {
    let d = proposal_digest(c.proposal_id, c.activate_at_batch, &c.kind);
    let mut seen = Vec::new();
    for (idx, sig) in &c.signatures {
        if seen.contains(idx) {
            return Err(SignedConfigError::DuplicateKey);
        }
        seen.push(*idx);
        let k = ops_keys
            .get(*idx as usize)
            .ok_or(SignedConfigError::UnknownKey)?;
        let sig: [u8; 64] = sig
            .as_slice()
            .try_into()
            .map_err(|_| SignedConfigError::BadSignature)?;
        k.verify(&d, &Signature::from_bytes(&sig))
            .map_err(|_| SignedConfigError::BadSignature)?;
    }
    if seen.len() < threshold {
        return Err(SignedConfigError::BelowThreshold);
    }
    Ok(())
}

/// Book changes become the replicas' signed records: operators hand each to every replica
/// (`Replica::offer_config`), and the book applies it in a batch at or after its activation.
pub fn to_book_record(c: &SignedConfig) -> Option<ff_replica::config::SignedBookConfig> {
    let provision = c.kind.book_provision()?;
    Some(ff_replica::config::SignedBookConfig {
        proposal_id: c.proposal_id,
        activate_at_batch: c.activate_at_batch,
        provision,
        signatures: c
            .signatures
            .iter()
            .map(|(i, s)| Some((*i, <[u8; 64]>::try_from(s.as_slice()).ok()?)))
            .collect::<Option<Vec<_>>>()?,
    })
}

/// Module changes become the runtime's `ConfigRecord`s (ff-strategy) so every replica switches
/// at the same sequence number. Other kinds are consumed by the ingress / key services.
pub fn to_runtime_record(c: &SignedConfig) -> Option<ff_strategy::records::ConfigRecord> {
    match c.kind {
        ProposalKind::ModuleUpgrade {
            market,
            module_hash,
            account,
            ..
        } => Some(ff_strategy::records::ConfigRecord::ModuleUpgrade {
            market,
            module_hash,
            activate_at_batch: c.activate_at_batch,
            account,
        }),
        ProposalKind::ModuleRemove { market, .. } => {
            Some(ff_strategy::records::ConfigRecord::ModuleRemove {
                market,
                at_batch: c.activate_at_batch,
            })
        }
        _ => None,
    }
}
