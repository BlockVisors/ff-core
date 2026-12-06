//! Control-plane rules: trade-only keys by default, withdrawal scope only through approved
//! proposals, 2-of-3 ops approval with separation of duties, activation at a batch boundary,
//! Family 3 refused while in shadow mode, and a verifiable audit chain over all of it.

use ed25519_dalek::{Signer, SigningKey};
use ff_control::audit::AuditLog;
use ff_control::governance::{
    proposal_digest, to_book_record, to_runtime_record, verify_signed_config, ProposalKind,
    ProposalStatus, SignedConfigError, ThresholdProfile,
};
use ff_control::{Control, ControlError, Role, Scope, User};

// ff:synthetic-begin: synthetic ops keys for tests only.
fn ops_key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[0x70 + i; 32])
}
// ff:synthetic-end

fn user(id: &str, tenant: Option<u32>, role: Role, ops: Option<u8>) -> User {
    User {
        id: id.into(),
        tenant,
        role,
        hardware_key: (role >= Role::Approver).then(|| format!("webauthn:{id}")),
        ops_key_index: ops,
    }
}

fn setup() -> (Control, u32, u32) {
    let ops: Vec<_> = (0..3).map(|i| ops_key(i).verifying_key()).collect();
    let mut c = Control::new(user("root", None, Role::Admin, None), ops, 2);
    let t1 = c.create_tenant("root", 1, "desk-a", vec![0]).unwrap();
    let t2 = c.create_tenant("root", 2, "desk-b", vec![1]).unwrap();
    c.add_user("root", 3, user("op-a", Some(t1), Role::Operator, None))
        .unwrap();
    c.add_user("root", 3, user("op-b", Some(t2), Role::Operator, None))
        .unwrap();
    for i in 0..3u8 {
        c.add_user(
            "root",
            4,
            user(&format!("appr{i}"), None, Role::Approver, Some(i)),
        )
        .unwrap();
    }
    (c, t1, t2)
}

fn sign(c: &Control, id: u64, i: u8) -> [u8; 64] {
    ops_key(i)
        .sign(&c.proposal(id).unwrap().digest())
        .to_bytes()
}

#[test]
fn keys_are_trade_only_by_default_and_withdraw_needs_approval() {
    let (mut c, t1, _) = setup();
    let (kid, secret) = c.issue_key("op-a", 10, t1, "bot", &[]).unwrap();
    let k = c.authenticate(&secret).unwrap();
    assert_eq!(
        k.scopes.iter().copied().collect::<Vec<_>>(),
        vec![Scope::Trade]
    );
    assert_eq!(
        c.issue_key("op-a", 11, t1, "bot2", &[Scope::Trade, Scope::Withdraw]),
        Err(ControlError::WithdrawScopeNeedsProposal)
    );

    let kind = ProposalKind::WithdrawScope {
        tenant: t1,
        key_id: kid,
        enable: true,
    };
    let pid = c.propose("op-a", 12, kind, 20).unwrap();
    assert_eq!(
        c.approve("appr0", 13, pid, sign(&c, pid, 0)),
        Ok(ProposalStatus::Pending)
    );
    assert_eq!(
        c.approve("appr1", 14, pid, sign(&c, pid, 1)),
        Ok(ProposalStatus::Approved)
    );
    // Approved is not active: nothing changes until the activation batch commits.
    assert!(!c
        .authenticate(&secret)
        .unwrap()
        .scopes
        .contains(&Scope::Withdraw));
    c.on_committed(15, 19);
    assert!(!c
        .authenticate(&secret)
        .unwrap()
        .scopes
        .contains(&Scope::Withdraw));
    c.on_committed(16, 20);
    assert!(c
        .authenticate(&secret)
        .unwrap()
        .scopes
        .contains(&Scope::Withdraw));
    assert_eq!(c.proposal(pid).unwrap().status, ProposalStatus::Active);

    c.revoke_key("op-a", 17, kid).unwrap();
    assert!(c.authenticate(&secret).is_none());
}

#[test]
fn approval_rules() {
    let (mut c, t1, t2) = setup();
    let kind = ProposalKind::Family1Profile {
        tenant: t1,
        profile: ThresholdProfile::Strict,
    };
    // Tenant operators cannot act on another tenant.
    assert_eq!(
        c.propose("op-b", 1, kind.clone(), 50),
        Err(ControlError::Forbidden)
    );
    let pid = c.propose("op-a", 1, kind, 50).unwrap();
    // Operators cannot approve; approvers sign only with their own ops key.
    assert_eq!(
        c.approve("op-a", 2, pid, [0; 64]),
        Err(ControlError::Forbidden)
    );
    assert_eq!(
        c.approve("appr0", 2, pid, sign(&c, pid, 1)),
        Err(ControlError::BadSignature)
    );
    c.approve("appr0", 3, pid, sign(&c, pid, 0)).unwrap();
    assert_eq!(
        c.approve("appr0", 4, pid, sign(&c, pid, 0)),
        Err(ControlError::AlreadyApproved)
    );
    c.approve("appr2", 5, pid, sign(&c, pid, 2)).unwrap();
    assert_eq!(
        c.approve("appr1", 6, pid, sign(&c, pid, 1)),
        Err(ControlError::NotPending)
    );

    // An approver who proposes cannot approve their own proposal.
    let own = c
        .propose(
            "appr1",
            7,
            ProposalKind::Family1Enable {
                tenant: t2,
                on: false,
            },
            50,
        )
        .unwrap();
    assert_eq!(
        c.approve("appr1", 8, own, sign(&c, own, 1)),
        Err(ControlError::SelfApproval)
    );

    // Approvers need a hardware key.
    let mut no_hw = user("appr9", None, Role::Approver, Some(0));
    no_hw.hardware_key = None;
    assert_eq!(
        c.add_user("root", 10, no_hw),
        Err(ControlError::HardwareKeyRequired)
    );
}

#[test]
fn family3_refused_and_activation_lead_enforced() {
    let (mut c, t1, _) = setup();
    assert_eq!(
        c.propose("op-a", 1, ProposalKind::Family3Params { tenant: t1 }, 100),
        Err(ControlError::Family3ShadowMode)
    );
    c.on_committed(2, 40);
    let k = ProposalKind::Family1Enable {
        tenant: t1,
        on: false,
    };
    assert_eq!(
        c.propose("op-a", 3, k.clone(), 47),
        Err(ControlError::ActivationTooSoon)
    );
    let pid = c.propose("op-a", 4, k, 48).unwrap();
    // Not approved in time: expires when its batch commits, and nothing changes.
    c.approve("appr0", 5, pid, sign(&c, pid, 0)).unwrap();
    c.on_committed(6, 48);
    assert_eq!(c.proposal(pid).unwrap().status, ProposalStatus::Expired);
    assert!(c.tenant(t1).unwrap().family1.enabled);
}

#[test]
fn signed_config_verifies_on_replicas_and_maps_to_runtime_records() {
    let (mut c, t1, _) = setup();
    let kind = ProposalKind::ModuleUpgrade {
        tenant: t1,
        market: 0,
        module_hash: [7; 32],
        account: 900,
    };
    let pid = c.propose("op-a", 1, kind, 30).unwrap();
    c.approve("appr1", 2, pid, sign(&c, pid, 1)).unwrap();
    c.approve("appr2", 3, pid, sign(&c, pid, 2)).unwrap();
    let sc = c.signed_configs()[0].clone();
    let keys: Vec<_> = (0..3).map(|i| ops_key(i).verifying_key()).collect();
    assert_eq!(verify_signed_config(&sc, &keys, 2), Ok(()));

    let mut short = sc.clone();
    short.signatures.pop();
    assert_eq!(
        verify_signed_config(&short, &keys, 2),
        Err(SignedConfigError::BelowThreshold)
    );
    let mut dup = sc.clone();
    dup.signatures[1] = dup.signatures[0].clone();
    assert_eq!(
        verify_signed_config(&dup, &keys, 2),
        Err(SignedConfigError::DuplicateKey)
    );
    let mut moved = sc.clone();
    moved.activate_at_batch += 1;
    assert_eq!(
        verify_signed_config(&moved, &keys, 2),
        Err(SignedConfigError::BadSignature)
    );
    assert_ne!(
        proposal_digest(pid, 30, &sc.kind),
        proposal_digest(pid, 31, &sc.kind)
    );

    match to_runtime_record(&sc) {
        Some(ff_strategy::records::ConfigRecord::ModuleUpgrade {
            market,
            activate_at_batch,
            account,
            ..
        }) => assert_eq!((market, activate_at_batch, account), (0, 30, 900)),
        other => panic!("unexpected {other:?}"),
    }
    c.on_committed(4, 30);
    assert_eq!(c.tenant(t1).unwrap().modules.len(), 1);
}

#[test]
fn every_action_is_in_a_valid_audit_chain() {
    let (mut c, t1, _) = setup();
    let (kid, _) = c.issue_key("op-a", 10, t1, "bot", &[]).unwrap();
    c.revoke_key("op-a", 11, kid).unwrap();
    let head = AuditLog::verify(c.audit.entries()).unwrap();
    assert_eq!(head, c.audit.head());
    let actions: Vec<&str> = c
        .audit
        .entries()
        .iter()
        .map(|e| e.action.as_str())
        .collect();
    assert_eq!(
        actions,
        [
            "bootstrap",
            "tenant.create",
            "tenant.create",
            "user.add",
            "user.add",
            "user.add",
            "user.add",
            "user.add",
            "key.issue",
            "key.revoke"
        ]
    );
    // Secrets never enter the log.
    assert!(c.audit.entries().iter().all(|e| !e.detail.contains("ffk_")));
}

#[test]
fn provisioning_proposals_become_book_records_the_replicas_verify() {
    let (mut c, t1, _) = setup();
    // ff:synthetic-begin
    let invite = SigningKey::from_bytes(&[0x61; 32]);
    // ff:synthetic-end
    let kind = |account: u32, invite_key: [u8; 32]| ProposalKind::ProvisionAccount {
        tenant: t1,
        account,
        max_order_qty: 1_000,
        max_notional: 1_000_000,
        max_open_orders: 10,
        invite_key,
    };
    let key = invite.verifying_key().to_bytes();
    let not_a_point = (0..=255u8)
        .map(|b| [b; 32])
        .find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_err())
        .unwrap();
    assert_eq!(
        c.propose("op-a", 1, kind(40, not_a_point), 30),
        Err(ControlError::BadInviteKey)
    );
    let pid = c.propose("op-a", 1, kind(40, key), 30).unwrap();
    assert_eq!(
        c.propose("op-a", 1, kind(40, key), 31),
        Err(ControlError::AccountAlreadyProposed),
        "one live proposal per account"
    );
    // The digest approvers sign is the one replicas recompute from the book record.
    let book = c.proposal(pid).unwrap().kind.book_provision().unwrap();
    assert_eq!(
        c.proposal(pid).unwrap().digest(),
        ff_book::governed::proposal_digest(pid, 30, &book)
    );
    assert_eq!(
        proposal_digest(pid, 30, &kind(40, key)),
        c.proposal(pid).unwrap().digest()
    );
    c.approve("appr0", 2, pid, sign(&c, pid, 0)).unwrap();
    c.approve("appr2", 3, pid, sign(&c, pid, 2)).unwrap();
    let rec = to_book_record(&c.signed_configs()[0]).unwrap();
    let ops = ff_replica::config::OpsKeys {
        keys: (0..3).map(|i| ops_key(i).verifying_key()).collect(),
        threshold: 2,
    };
    assert!(rec.verify(&ops));
    let mut short = rec.clone();
    short.signatures.pop();
    assert!(!short.verify(&ops), "below threshold");
    let mut moved = rec.clone();
    moved.provision.account = 41;
    assert!(!moved.verify(&ops), "signatures bind the account");
    // Other kinds are not book records.
    let pid2 = c
        .propose(
            "op-a",
            4,
            ProposalKind::Family1Enable {
                tenant: t1,
                on: false,
            },
            30,
        )
        .unwrap();
    c.approve("appr0", 5, pid2, sign(&c, pid2, 0)).unwrap();
    c.approve("appr1", 6, pid2, sign(&c, pid2, 1)).unwrap();
    assert!(to_book_record(&c.signed_configs()[1]).is_none());
    // Activation records the account and its invite key on the tenant, never a secret.
    c.on_committed(7, 30);
    let t = c.tenant(t1).unwrap();
    assert_eq!(t.accounts.len(), 1);
    assert_eq!(t.accounts[&40], format!("0x{}", ff_settle_hex(&key)));
    assert_eq!(
        c.propose("op-a", 8, kind(40, key), 60),
        Err(ControlError::AccountAlreadyProposed),
        "an existing account cannot be provisioned again"
    );
}

fn ff_settle_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
