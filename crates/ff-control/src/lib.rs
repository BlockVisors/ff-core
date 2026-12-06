//! Tenant control plane (Arch §6.12) behind the operator console (§6.13, App. A).
//!
//! * [`Control`]: tenants (OD-2 option A: logical tenants in one neighborhood), users and roles,
//!   scoped API keys (trade-only by default, withdrawal scope off by default and only turned on
//!   through an approved proposal), and governed config proposals.
//! * [`governance`]: proposal encoding, 2-of-3 ops-key approval, signed config records with an
//!   activation batch, and the replica-side check.
//! * [`audit`]: the append-only hash-chained audit log every action writes to.
//! * [`redact`]: server-side removal of `[TS]` names from anything the console receives.
//!
//! Storage here is in memory. Production keeps control metadata in PostgreSQL off the hot path;
//! SSO/OIDC login and hardware-key (WebAuthn) verification sit in front of this API and are not
//! built in Phase 5 (only the "has a registered hardware key" requirement is enforced).

pub mod audit;
pub mod governance;
pub mod redact;

use audit::AuditLog;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use governance::{
    Approval, Proposal, ProposalKind, ProposalStatus, QuarantineDisposition, SignedConfig,
    ThresholdProfile,
};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn hex32<S: serde::Serializer>(b: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("0x{}", hex(b)))
}

pub(crate) fn hex64<S: serde::Serializer>(b: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("0x{}", hex(b)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Role {
    Viewer,
    /// Proposes changes, issues trade keys for its tenant.
    Operator,
    /// Holds one ops key and approves proposals. Requires a hardware key.
    Approver,
    /// Manages tenants and users. Requires a hardware key.
    Admin,
}

#[derive(Clone, Debug, Serialize)]
pub struct User {
    pub id: String,
    /// `None` for platform ops staff (all tenants).
    pub tenant: Option<u32>,
    pub role: Role,
    /// WebAuthn credential id of the registered hardware key, if any.
    pub hardware_key: Option<String>,
    /// For approvers: which ops key (0..3) the user's hardware wallet holds.
    pub ops_key_index: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Scope {
    Read,
    Trade,
    Withdraw,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApiKey {
    pub id: u64,
    pub tenant: u32,
    pub label: String,
    pub scopes: BTreeSet<Scope>,
    #[serde(skip)]
    secret_hash: [u8; 32],
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Family1Settings {
    pub enabled: bool,
    pub profile: ThresholdProfile,
    pub disposition: QuarantineDisposition,
}

#[derive(Clone, Debug, Serialize)]
pub struct Tenant {
    pub id: u32,
    pub name: String,
    pub markets: Vec<u32>,
    pub family1: Family1Settings,
    /// market -> (module hash hex, vault account).
    pub modules: BTreeMap<u32, (String, u32)>,
    /// Book accounts provisioned by activated proposals: account -> invite public key hex.
    pub accounts: BTreeMap<u32, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    UnknownUser,
    UnknownTenant,
    UnknownKey,
    UnknownProposal,
    Forbidden,
    HardwareKeyRequired,
    /// Withdrawal scope is only granted through an approved proposal.
    WithdrawScopeNeedsProposal,
    /// Family 3 stays in shadow mode until privacy counsel signs off.
    Family3ShadowMode,
    /// Activation must be at least `min_lead_batches` after the last committed batch.
    ActivationTooSoon,
    SelfApproval,
    AlreadyApproved,
    WrongOpsKey,
    BadSignature,
    NotPending,
    /// A provisioning proposal's invite key is not a valid ed25519 public key.
    BadInviteKey,
    /// Another live proposal already provisions this account.
    AccountAlreadyProposed,
}

pub struct Control {
    tenants: BTreeMap<u32, Tenant>,
    users: BTreeMap<String, User>,
    keys: BTreeMap<u64, ApiKey>,
    proposals: BTreeMap<u64, Proposal>,
    signed: Vec<SignedConfig>,
    ops_keys: Vec<VerifyingKey>,
    pub threshold: usize,
    pub min_lead_batches: u64,
    committed_batch: u64,
    next_key: u64,
    next_proposal: u64,
    pub audit: AuditLog,
}

impl Control {
    /// `bootstrap_admin` is the first admin (must have a hardware key). `ops_keys` are the three
    /// governance keys; `threshold` is 2 for 2-of-3.
    pub fn new(bootstrap_admin: User, ops_keys: Vec<VerifyingKey>, threshold: usize) -> Self {
        assert!(bootstrap_admin.role == Role::Admin && bootstrap_admin.hardware_key.is_some());
        assert!(threshold >= 2 && threshold <= ops_keys.len());
        let mut c = Self {
            tenants: BTreeMap::new(),
            users: BTreeMap::new(),
            keys: BTreeMap::new(),
            proposals: BTreeMap::new(),
            signed: Vec::new(),
            ops_keys,
            threshold,
            min_lead_batches: 8,
            committed_batch: 0,
            next_key: 1,
            next_proposal: 1,
            audit: AuditLog::default(),
        };
        c.audit
            .append(0, &bootstrap_admin.id, "bootstrap", "first admin");
        c.users.insert(bootstrap_admin.id.clone(), bootstrap_admin);
        c
    }

    fn user(&self, id: &str) -> Result<&User, ControlError> {
        self.users.get(id).ok_or(ControlError::UnknownUser)
    }

    fn can_act_on(u: &User, tenant: u32) -> bool {
        match u.tenant {
            None => true,
            Some(t) => t == tenant,
        }
    }

    pub fn tenants(&self) -> impl Iterator<Item = &Tenant> {
        self.tenants.values()
    }

    pub fn tenant(&self, id: u32) -> Option<&Tenant> {
        self.tenants.get(&id)
    }

    pub fn users(&self) -> impl Iterator<Item = &User> {
        self.users.values()
    }

    pub fn keys(&self, tenant: u32) -> impl Iterator<Item = &ApiKey> {
        self.keys.values().filter(move |k| k.tenant == tenant)
    }

    pub fn proposals(&self) -> impl Iterator<Item = &Proposal> {
        self.proposals.values()
    }

    pub fn proposal(&self, id: u64) -> Option<&Proposal> {
        self.proposals.get(&id)
    }

    /// Approved configs in approval order, for the governance service to sequence.
    pub fn signed_configs(&self) -> &[SignedConfig] {
        &self.signed
    }

    pub fn committed_batch(&self) -> u64 {
        self.committed_batch
    }

    pub fn create_tenant(
        &mut self,
        actor: &str,
        now: u64,
        name: &str,
        markets: Vec<u32>,
    ) -> Result<u32, ControlError> {
        let u = self.user(actor)?;
        if u.role != Role::Admin || u.tenant.is_some() {
            return Err(ControlError::Forbidden);
        }
        let id = self.tenants.keys().next_back().map_or(1, |k| k + 1);
        self.tenants.insert(
            id,
            Tenant {
                id,
                name: name.into(),
                markets: markets.clone(),
                family1: Family1Settings {
                    enabled: true,
                    profile: ThresholdProfile::Standard,
                    disposition: QuarantineDisposition::DelayReinspect,
                },
                modules: BTreeMap::new(),
                accounts: BTreeMap::new(),
            },
        );
        self.audit.append(
            now,
            actor,
            "tenant.create",
            &format!("id={id} name={name} markets={markets:?}"),
        );
        Ok(id)
    }

    pub fn add_user(&mut self, actor: &str, now: u64, user: User) -> Result<(), ControlError> {
        let a = self.user(actor)?;
        if a.role != Role::Admin {
            return Err(ControlError::Forbidden);
        }
        if let Some(t) = user.tenant {
            if !Self::can_act_on(a, t) {
                return Err(ControlError::Forbidden);
            }
            if !self.tenants.contains_key(&t) {
                return Err(ControlError::UnknownTenant);
            }
        }
        if user.role >= Role::Approver && user.hardware_key.is_none() {
            return Err(ControlError::HardwareKeyRequired);
        }
        if user.role == Role::Approver
            && (user.tenant.is_some()
                || match user.ops_key_index {
                    None => true,
                    Some(i) => i as usize >= self.ops_keys.len(),
                })
        {
            return Err(ControlError::WrongOpsKey);
        }
        self.audit.append(
            now,
            actor,
            "user.add",
            &format!(
                "id={} role={:?} tenant={:?}",
                user.id, user.role, user.tenant
            ),
        );
        self.users.insert(user.id.clone(), user);
        Ok(())
    }

    /// Issue an API key. Scopes may include Read and Trade only; the secret is returned once and
    /// only its hash is kept.
    pub fn issue_key(
        &mut self,
        actor: &str,
        now: u64,
        tenant: u32,
        label: &str,
        scopes: &[Scope],
    ) -> Result<(u64, String), ControlError> {
        let u = self.user(actor)?;
        if u.role < Role::Operator || !Self::can_act_on(u, tenant) {
            return Err(ControlError::Forbidden);
        }
        if !self.tenants.contains_key(&tenant) {
            return Err(ControlError::UnknownTenant);
        }
        if scopes.contains(&Scope::Withdraw) {
            return Err(ControlError::WithdrawScopeNeedsProposal);
        }
        let mut s: BTreeSet<Scope> = scopes.iter().copied().collect();
        if s.is_empty() {
            s.insert(Scope::Trade);
        }
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let secret_hex = format!("ffk_{}", hex(&secret));
        let id = self.next_key;
        self.next_key += 1;
        self.keys.insert(
            id,
            ApiKey {
                id,
                tenant,
                label: label.into(),
                scopes: s.clone(),
                secret_hash: Sha256::digest(secret_hex.as_bytes()).into(),
                revoked: false,
            },
        );
        self.audit.append(
            now,
            actor,
            "key.issue",
            &format!("id={id} tenant={tenant} scopes={s:?}"),
        );
        Ok((id, secret_hex))
    }

    pub fn authenticate(&self, secret: &str) -> Option<&ApiKey> {
        let h: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        self.keys
            .values()
            .find(|k| !k.revoked && k.secret_hash == h)
    }

    pub fn revoke_key(&mut self, actor: &str, now: u64, key_id: u64) -> Result<(), ControlError> {
        let u = self.user(actor)?.clone();
        let k = self.keys.get_mut(&key_id).ok_or(ControlError::UnknownKey)?;
        if u.role < Role::Operator || !Self::can_act_on(&u, k.tenant) {
            return Err(ControlError::Forbidden);
        }
        // Revocation is immediate and needs no approval: it only removes capability.
        k.revoked = true;
        self.audit
            .append(now, actor, "key.revoke", &format!("id={key_id}"));
        Ok(())
    }

    pub fn propose(
        &mut self,
        actor: &str,
        now: u64,
        kind: ProposalKind,
        activate_at_batch: u64,
    ) -> Result<u64, ControlError> {
        let u = self.user(actor)?;
        let t = kind.tenant();
        if u.role < Role::Operator || !Self::can_act_on(u, t) {
            return Err(ControlError::Forbidden);
        }
        if !self.tenants.contains_key(&t) {
            return Err(ControlError::UnknownTenant);
        }
        if matches!(kind, ProposalKind::Family3Params { .. }) {
            return Err(ControlError::Family3ShadowMode);
        }
        if let ProposalKind::WithdrawScope { key_id, tenant, .. } = &kind {
            if !matches!(self.keys.get(key_id), Some(k) if k.tenant == *tenant) {
                return Err(ControlError::UnknownKey);
            }
        }
        if let ProposalKind::ProvisionAccount {
            account,
            invite_key,
            ..
        } = &kind
        {
            if VerifyingKey::from_bytes(invite_key).is_err() {
                return Err(ControlError::BadInviteKey);
            }
            let taken = self.tenants.values().any(|t| t.accounts.contains_key(account))
                || self.proposals.values().any(|p| {
                    matches!(p.status, ProposalStatus::Pending | ProposalStatus::Approved)
                        && matches!(p.kind, ProposalKind::ProvisionAccount { account: a, .. } if a == *account)
                });
            if taken {
                return Err(ControlError::AccountAlreadyProposed);
            }
        }
        if activate_at_batch < self.committed_batch + self.min_lead_batches {
            return Err(ControlError::ActivationTooSoon);
        }
        let id = self.next_proposal;
        self.next_proposal += 1;
        self.audit.append(
            now,
            actor,
            "proposal.create",
            &format!("id={id} activate_at={activate_at_batch} kind={kind:?}"),
        );
        self.proposals.insert(
            id,
            Proposal {
                id,
                kind,
                proposer: actor.into(),
                activate_at_batch,
                status: ProposalStatus::Pending,
                approvals: Vec::new(),
                created_ns: now,
            },
        );
        Ok(id)
    }

    /// Record one approver's ops-key signature over the proposal digest. The signature is made
    /// on the approver's hardware wallet; this only verifies it.
    pub fn approve(
        &mut self,
        actor: &str,
        now: u64,
        proposal_id: u64,
        signature: [u8; 64],
    ) -> Result<ProposalStatus, ControlError> {
        let u = self.user(actor)?.clone();
        if u.role != Role::Approver {
            return Err(ControlError::Forbidden);
        }
        if u.hardware_key.is_none() {
            return Err(ControlError::HardwareKeyRequired);
        }
        let idx = u.ops_key_index.ok_or(ControlError::WrongOpsKey)?;
        let vk = *self
            .ops_keys
            .get(idx as usize)
            .ok_or(ControlError::WrongOpsKey)?;
        let p = self
            .proposals
            .get_mut(&proposal_id)
            .ok_or(ControlError::UnknownProposal)?;
        if p.status != ProposalStatus::Pending {
            return Err(ControlError::NotPending);
        }
        if p.proposer == actor {
            return Err(ControlError::SelfApproval);
        }
        if p.approvals
            .iter()
            .any(|a| a.ops_key_index == idx || a.approver == actor)
        {
            return Err(ControlError::AlreadyApproved);
        }
        vk.verify(&p.digest(), &Signature::from_bytes(&signature))
            .map_err(|_| ControlError::BadSignature)?;
        p.approvals.push(Approval {
            ops_key_index: idx,
            approver: actor.into(),
            signature,
        });
        let mut detail = format!("id={proposal_id} ops_key={idx}");
        if p.approvals.len() >= self.threshold {
            p.status = ProposalStatus::Approved;
            self.signed.push(SignedConfig {
                proposal_id,
                kind: p.kind.clone(),
                activate_at_batch: p.activate_at_batch,
                signatures: p
                    .approvals
                    .iter()
                    .map(|a| (a.ops_key_index, a.signature.to_vec()))
                    .collect(),
            });
            detail.push_str(" threshold reached");
        }
        let status = p.status;
        self.audit.append(now, actor, "proposal.approve", &detail);
        Ok(status)
    }

    pub fn reject(&mut self, actor: &str, now: u64, proposal_id: u64) -> Result<(), ControlError> {
        let u = self.user(actor)?;
        if u.role < Role::Approver {
            return Err(ControlError::Forbidden);
        }
        let p = self
            .proposals
            .get_mut(&proposal_id)
            .ok_or(ControlError::UnknownProposal)?;
        if p.status != ProposalStatus::Pending {
            return Err(ControlError::NotPending);
        }
        p.status = ProposalStatus::Rejected;
        self.audit
            .append(now, actor, "proposal.reject", &format!("id={proposal_id}"));
        Ok(())
    }

    /// Mirror the replicated path: called when the neighborhood commits `batch_seq`. Approved
    /// proposals whose activation batch is reached become Active and their effect is recorded;
    /// pending ones that missed their activation batch expire.
    pub fn on_committed(&mut self, now: u64, batch_seq: u64) {
        if batch_seq <= self.committed_batch {
            return;
        }
        self.committed_batch = batch_seq;
        let ids: Vec<u64> = self.proposals.keys().copied().collect();
        for id in ids {
            let p = &self.proposals[&id];
            if p.activate_at_batch > batch_seq {
                continue;
            }
            match p.status {
                ProposalStatus::Pending => {
                    self.proposals.get_mut(&id).expect("present").status = ProposalStatus::Expired;
                    self.audit
                        .append(now, "system", "proposal.expire", &format!("id={id}"));
                }
                ProposalStatus::Approved => {
                    let kind = p.kind.clone();
                    self.apply(&kind);
                    self.proposals.get_mut(&id).expect("present").status = ProposalStatus::Active;
                    self.audit.append(
                        now,
                        "system",
                        "proposal.activate",
                        &format!("id={id} batch={batch_seq}"),
                    );
                }
                _ => {}
            }
        }
    }

    fn apply(&mut self, kind: &ProposalKind) {
        match *kind {
            ProposalKind::Family1Enable { tenant, on } => {
                if let Some(t) = self.tenants.get_mut(&tenant) {
                    t.family1.enabled = on;
                }
            }
            ProposalKind::Family1Profile { tenant, profile } => {
                if let Some(t) = self.tenants.get_mut(&tenant) {
                    t.family1.profile = profile;
                }
            }
            ProposalKind::Family1Disposition {
                tenant,
                disposition,
            } => {
                if let Some(t) = self.tenants.get_mut(&tenant) {
                    t.family1.disposition = disposition;
                }
            }
            ProposalKind::ModuleUpgrade {
                tenant,
                market,
                module_hash,
                account,
            } => {
                if let Some(t) = self.tenants.get_mut(&tenant) {
                    t.modules
                        .insert(market, (format!("0x{}", hex(&module_hash)), account));
                }
            }
            ProposalKind::ModuleRemove { tenant, market } => {
                if let Some(t) = self.tenants.get_mut(&tenant) {
                    t.modules.remove(&market);
                }
            }
            ProposalKind::WithdrawScope { key_id, enable, .. } => {
                if let Some(k) = self.keys.get_mut(&key_id) {
                    if enable {
                        k.scopes.insert(Scope::Withdraw);
                    } else {
                        k.scopes.remove(&Scope::Withdraw);
                    }
                }
            }
            ProposalKind::ProvisionAccount {
                tenant,
                account,
                invite_key,
                ..
            } => {
                if let Some(t) = self.tenants.get_mut(&tenant) {
                    t.accounts
                        .insert(account, format!("0x{}", hex(&invite_key)));
                }
            }
            ProposalKind::Family3Params { .. } => unreachable!("refused at propose"),
        }
    }
}
