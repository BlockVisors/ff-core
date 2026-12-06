//! The feed's wire format round-trips exactly and refuses anything else.

use ed25519_dalek::{Signer, SigningKey};
use ff_book::governed::{proposal_digest, AccountProvision};
use ff_book::AccountLimits;
use ff_config_feed::{accept, wire, FeedError};
use ff_replica::config::{OpsKeys, SignedBookConfig};
use serde_json::Value;

// ff:synthetic-begin
fn ops(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[0x80 + i; 32])
}
// ff:synthetic-end

fn record(id: u64, account: u32) -> SignedBookConfig {
    let provision = AccountProvision {
        tenant: 2,
        account,
        limits: AccountLimits {
            max_order_qty: 7,
            max_notional: u64::MAX,
            max_open_orders: 3,
        },
        invite_key: SigningKey::from_bytes(&[0x44; 32])
            .verifying_key()
            .to_bytes(),
    };
    let d = proposal_digest(id, 90, &provision);
    SignedBookConfig {
        proposal_id: id,
        activate_at_batch: 90,
        provision,
        signatures: [0u8, 2]
            .iter()
            .map(|&i| (i, ops(i).sign(&d).to_bytes()))
            .collect(),
    }
}

fn keys() -> OpsKeys {
    OpsKeys {
        keys: (0..3).map(|i| ops(i).verifying_key()).collect(),
        threshold: 2,
    }
}

#[test]
fn records_round_trip_and_verify() {
    let rs = vec![record(3, 60), record(5, 61)];
    let text = serde_json::to_vec(&wire::encode_feed(&rs)).unwrap();
    let back = wire::parse_feed(&text).unwrap();
    assert_eq!(back, rs);
    assert_eq!(accept(&back, 0, &keys()), Ok(rs.clone()));
    assert_eq!(
        accept(&back, 3, &keys()),
        Err(FeedError::BadRecord(3)),
        "at or below cursor"
    );
    assert_eq!(accept(&[], 9, &keys()), Ok(Vec::new()));
}

#[test]
fn malformed_responses_are_refused() {
    let good = wire::encode_feed(&[record(3, 60)]);
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        wire::parse_feed(&serde_json::to_vec(&v).unwrap())
    };
    assert!(wire::parse_feed(b"not json").is_err());
    assert!(wire::parse_feed(b"{}").is_err());
    assert!(mutate(&|v| v["records"][0]["proposal_id"] = (-1).into()).is_err());
    assert!(mutate(&|v| v["records"][0]["proposal_id"] = 1.5.into()).is_err());
    assert!(mutate(&|v| v["records"][0]["provision"]["account"] = (1u64 << 33).into()).is_err());
    assert!(mutate(&|v| v["records"][0]["provision"]["invite_key"] = "0x12".into()).is_err());
    assert!(
        mutate(&|v| v["records"][0]["provision"]["invite_key"] = "44".repeat(32).into()).is_err(),
        "0x prefix required"
    );
    assert!(mutate(&|v| v["records"][0]["signatures"][0]["signature"] = "0xzz".into()).is_err());
    assert!(mutate(&|v| v["records"][0]["signatures"][0]["ops_key"] = 300.into()).is_err());
    assert!(mutate(&|v| {
        let s = v["records"][0]["signatures"][0].clone();
        v["records"][0]["signatures"] = Value::Array(vec![s; 17]);
    })
    .is_err());
    // A well-formed but altered record parses, and verification refuses it.
    let altered = mutate(&|v| v["records"][0]["activate_at_batch"] = 91.into()).unwrap();
    assert_eq!(accept(&altered, 0, &keys()), Err(FeedError::BadRecord(3)));
    // The informational digest is ignored (replicas recompute it).
    let renamed = mutate(&|v| v["records"][0]["digest"] = "0x00".into()).unwrap();
    assert_eq!(accept(&renamed, 0, &keys()).unwrap().len(), 1);
}
