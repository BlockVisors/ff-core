//! Server-side redaction (Arch §6.13 "Data access", invariant I9). Anything the console API
//! serializes passes through [`redact`] first. It removes every object key that names a
//! registered `[TS]` parameter (config/ts-schema.json) or a value derived from one, so a mistake
//! in a handler cannot put a trade-secret value on the wire.

use serde_json::Value;
use std::sync::OnceLock;

const SCHEMA: &str = include_str!("../../../config/ts-schema.json");

/// Keys that carry values derived from `[TS]` parameters even though their names differ:
/// the enforced fuel/memory limits reveal the margins, and raw thresholds reveal profile values.
pub const DERIVED: &[&str] = &[
    "fuel_limit",
    "memory_limit_pages",
    "enforced_fuel",
    "qualify_threshold",
    "breaker_ceiling",
    "rearm_threshold",
    "drift_limit",
    "profile_values",
];

fn ts_names() -> &'static [String] {
    static NAMES: OnceLock<Vec<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let v: Value = serde_json::from_str(SCHEMA).expect("ts-schema.json parses");
        v["keys"]
            .as_array()
            .expect("keys array")
            .iter()
            .filter_map(|k| k["name"].as_str().map(str::to_ascii_lowercase))
            .collect()
    })
}

pub fn is_secret_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ts_names().contains(&k) || DERIVED.contains(&k.as_str())
}

/// Remove secret keys at any depth. Returns the number of keys removed.
pub fn redact(v: &mut Value) -> usize {
    match v {
        Value::Object(m) => {
            let before = m.len();
            m.retain(|k, _| !is_secret_key(k));
            let mut n = before - m.len();
            for x in m.values_mut() {
                n += redact(x);
            }
            n
        }
        Value::Array(a) => a.iter_mut().map(redact).sum(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn removes_registered_and_derived_names_at_any_depth() {
        // ff:synthetic-begin: placeholder values to exercise redaction, not real parameters.
        let mut v = json!({
            "breaker": "CLOSED",
            "F_MAX_Q16": 1,
            "modules": [{"fuel_used": 10, "fuel_limit": 99, "mu_f_q16": 3}],
            "nested": {"ece": 12, "ece_drift_max_ppm": 4}
        });
        // ff:synthetic-end
        assert_eq!(redact(&mut v), 4);
        assert_eq!(
            v,
            json!({"breaker": "CLOSED", "modules": [{"fuel_used": 10}], "nested": {"ece": 12}})
        );
    }

    #[test]
    fn schema_is_loaded() {
        assert!(ts_names().len() >= 20);
    }
}
