//! The feed's JSON format, shared by the control plane (which writes it) and the fetcher (which
//! reads it strictly: unknown shapes are refused, numbers must be integers, hex must be exact).
//!
//! ```json
//! {"records": [{"proposal_id": 1, "activate_at_batch": 40,
//!   "provision": {"tenant": 1, "account": 50, "max_order_qty": 1000, "max_notional": 1000000,
//!                 "max_open_orders": 10, "invite_key": "0x…32 bytes"},
//!   "signatures": [{"ops_key": 0, "signature": "0x…64 bytes"}]}]}
//! ```

use ff_book::governed::AccountProvision;
use ff_book::AccountLimits;
use ff_replica::config::SignedBookConfig;
use serde_json::{json, Value};

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn unhex<const N: usize>(v: &Value, what: &str) -> Result<[u8; N], String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: not a string"))?;
    let s = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("{what}: no 0x"))?;
    if s.len() != 2 * N {
        return Err(format!("{what}: wrong length"));
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| format!("{what}: hex"))?;
    }
    Ok(out)
}

fn int(v: &Value, k: &str) -> Result<u64, String> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{k}: not an integer"))
}

fn int32(v: &Value, k: &str) -> Result<u32, String> {
    u32::try_from(int(v, k)?).map_err(|_| format!("{k}: out of range"))
}

/// One record as JSON (with the digest the ops keys signed, for operators to read).
pub fn encode_record(r: &SignedBookConfig) -> Value {
    let p = &r.provision;
    json!({
        "proposal_id": r.proposal_id,
        "activate_at_batch": r.activate_at_batch,
        "digest": hex(&r.digest()),
        "provision": {
            "tenant": p.tenant, "account": p.account,
            "max_order_qty": p.limits.max_order_qty,
            "max_notional": p.limits.max_notional,
            "max_open_orders": p.limits.max_open_orders,
            "invite_key": hex(&p.invite_key),
        },
        "signatures": r.signatures.iter()
            .map(|(i, s)| json!({"ops_key": i, "signature": hex(s)}))
            .collect::<Vec<_>>(),
    })
}

/// A feed response.
pub fn encode_feed(records: &[SignedBookConfig]) -> Value {
    json!({ "records": records.iter().map(encode_record).collect::<Vec<_>>() })
}

/// Reads one record. The `digest` field is informational and ignored: replicas recompute it.
pub fn parse_record(v: &Value) -> Result<SignedBookConfig, String> {
    let p = v.get("provision").ok_or("provision missing")?;
    let sigs = v
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or("signatures missing")?;
    if sigs.len() > 16 {
        return Err("too many signatures".into());
    }
    Ok(SignedBookConfig {
        proposal_id: int(v, "proposal_id")?,
        activate_at_batch: int(v, "activate_at_batch")?,
        provision: AccountProvision {
            tenant: int32(p, "tenant")?,
            account: int32(p, "account")?,
            limits: AccountLimits {
                max_order_qty: int(p, "max_order_qty")?,
                max_notional: int(p, "max_notional")?,
                max_open_orders: int32(p, "max_open_orders")?,
            },
            invite_key: unhex::<32>(p.get("invite_key").unwrap_or(&Value::Null), "invite_key")?,
        },
        signatures: sigs
            .iter()
            .map(|s| {
                let i = u8::try_from(int(s, "ops_key")?).map_err(|_| "ops_key: out of range")?;
                let sig = unhex::<64>(s.get("signature").unwrap_or(&Value::Null), "signature")?;
                Ok((i, sig))
            })
            .collect::<Result<_, String>>()?,
    })
}

/// Reads a feed response.
pub fn parse_feed(body: &[u8]) -> Result<Vec<SignedBookConfig>, String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("json: {e}"))?;
    v.get("records")
        .and_then(Value::as_array)
        .ok_or("records missing")?
        .iter()
        .map(parse_record)
        .collect()
}
