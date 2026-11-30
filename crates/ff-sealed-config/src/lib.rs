//! Trade-secret parameter handling (invariant I9).
//!
//! * The register (`config/ts-schema.json`) holds key NAMES only and is compiled in.
//! * Values come from a sealed JSON bundle outside any repo, pointed to by `FF_SEALED_CONFIG`.
//!   Values must be non-negative integers (I7: no floats), every registered key must be present,
//!   and unknown keys are rejected, so a typo can never silently fall back to a default.
//! * [`scan_for_leaks`] finds a registered key name sitting next to a literal value in any text.
//!   `ff-guardrail-lint` runs it over the whole tree in CI.

use std::collections::BTreeMap;
use std::fmt;

pub const SCHEMA_JSON: &str = include_str!("../../../config/ts-schema.json");
pub const ENV_VAR: &str = "FF_SEALED_CONFIG";

#[derive(serde::Deserialize)]
struct Schema {
    schema_version: u32,
    keys: Vec<SchemaKey>,
}
#[derive(serde::Deserialize)]
struct SchemaKey {
    name: String,
}

/// Registered `[TS]` key names, sorted.
pub fn key_names() -> Vec<String> {
    let s: Schema = serde_json::from_str(SCHEMA_JSON).expect("ts-schema.json is valid");
    let mut v: Vec<String> = s.keys.into_iter().map(|k| k.name).collect();
    v.sort();
    v
}

pub fn schema_version() -> u32 {
    serde_json::from_str::<Schema>(SCHEMA_JSON)
        .expect("ts-schema.json is valid")
        .schema_version
}

#[derive(Debug, PartialEq, Eq)]
pub enum SealedError {
    EnvMissing,
    Io(String),
    Parse(String),
    SchemaVersion { expected: u32, found: u32 },
    MissingKey(String),
    UnknownKey(String),
    NotInteger(String),
}
impl fmt::Display for SealedError {
    // Never print values: only key names and error kinds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SealedError {}

/// A loaded, validated sealed bundle. `Debug` is redacted on purpose.
pub struct SealedConfig {
    version_stamp: String,
    values: BTreeMap<String, u64>,
}

impl fmt::Debug for SealedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SealedConfig {{ version_stamp: {:?}, keys: {}, values: <redacted> }}",
            self.version_stamp,
            self.values.len()
        )
    }
}

impl SealedConfig {
    pub fn from_env() -> Result<Self, SealedError> {
        let p = std::env::var(ENV_VAR).map_err(|_| SealedError::EnvMissing)?;
        let text =
            std::fs::read_to_string(&p).map_err(|e| SealedError::Io(e.kind().to_string()))?;
        Self::from_json(&text)
    }

    /// Bundle shape: `{"schema_version":1,"version_stamp":"...","values":{"key":123,...}}`.
    pub fn from_json(text: &str) -> Result<Self, SealedError> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| SealedError::Parse(e.classify_name()))?;
        let found = v
            .get("schema_version")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as u32;
        let expected = schema_version();
        if found != expected {
            return Err(SealedError::SchemaVersion { expected, found });
        }
        let version_stamp = v
            .get("version_stamp")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let obj = v
            .get("values")
            .and_then(|x| x.as_object())
            .ok_or_else(|| SealedError::Parse("values".into()))?;
        let names = key_names();
        for k in obj.keys() {
            if !names.iter().any(|n| n == k) {
                return Err(SealedError::UnknownKey(k.clone()));
            }
        }
        let mut values = BTreeMap::new();
        for n in &names {
            let raw = obj
                .get(n)
                .ok_or_else(|| SealedError::MissingKey(n.clone()))?;
            let x = raw
                .as_u64()
                .ok_or_else(|| SealedError::NotInteger(n.clone()))?;
            values.insert(n.clone(), x);
        }
        Ok(Self {
            version_stamp,
            values,
        })
    }

    pub fn get(&self, key: &str) -> u64 {
        *self
            .values
            .get(key)
            .unwrap_or_else(|| panic!("unregistered [TS] key requested: {key}"))
    }
    pub fn version_stamp(&self) -> &str {
        &self.version_stamp
    }
}

trait ClassifyName {
    fn classify_name(&self) -> String;
}
impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> String {
        format!("{:?} at line {}", self.classify(), self.line())
    }
}

/// One leak finding: a registered key next to a literal value.
#[derive(Debug, PartialEq, Eq)]
pub struct Leak {
    pub line: usize,
    pub key: String,
}

/// Flags `key` followed (after optional quotes, spaces, `:`, `=`, `=>`) by a digit, `-`, `[`, `0x`
/// or a quoted string. Prose that only names a key ("set w1_q16 in the sealed store") passes.
/// Lines containing `ff:allow-synthetic`, and lines between `ff:synthetic-begin` and
/// `ff:synthetic-end`, are skipped. The markers are reserved for synthetic test fixtures whose
/// values are deliberately not production values; review checks every use.
pub fn scan_for_leaks(text: &str, keys: &[String]) -> Vec<Leak> {
    let mut out = Vec::new();
    let mut in_block = false;
    for (i, line) in text.lines().enumerate() {
        if line.contains("ff:synthetic-begin") {
            in_block = true;
        }
        if line.contains("ff:synthetic-end") {
            in_block = false;
            continue;
        }
        if in_block || line.contains("ff:allow-synthetic") {
            continue;
        }
        for k in keys {
            let mut start = 0;
            while let Some(pos) = line[start..].find(k.as_str()) {
                let at = start + pos;
                let before_ok = at == 0 || !is_ident(line.as_bytes()[at - 1]);
                let rest = &line[at + k.len()..];
                let after_ok = rest.as_bytes().first().map_or(true, |&b| !is_ident(b));
                if before_ok && after_ok && assigns_literal(rest) {
                    out.push(Leak {
                        line: i + 1,
                        key: k.clone(),
                    });
                }
                start = at + k.len();
            }
        }
    }
    out
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn assigns_literal(rest: &str) -> bool {
    let r = rest.trim_start_matches(['"', '\'', '`']).trim_start();
    let r = if let Some(x) = r.strip_prefix("=>") {
        x
    } else if let Some(x) = r.strip_prefix(':') {
        x
    } else if let Some(x) = r.strip_prefix('=') {
        if x.starts_with('=') {
            return false;
        }
        x
    } else {
        return false;
    };
    let r = r.trim_start();
    matches!(r.as_bytes().first(), Some(b) if b.is_ascii_digit() || *b == b'-' || *b == b'[' || *b == b'"' || *b == b'\'')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(extra: &str) -> String {
        let vals: Vec<String> = key_names().iter().map(|k| format!("\"{k}\":1")).collect(); // ff:allow-synthetic
        format!(
            "{{\"schema_version\":1,\"version_stamp\":\"test\",\"values\":{{{}{extra}}}}}",
            vals.join(",")
        )
    }

    #[test]
    fn loads_complete_bundle_and_redacts_debug() {
        let c = SealedConfig::from_json(&bundle("")).unwrap();
        assert_eq!(c.get("w1_q16"), 1);
        assert!(format!("{c:?}").contains("<redacted>"));
    }

    #[test]
    fn rejects_unknown_missing_and_float() {
        assert!(matches!(
            SealedConfig::from_json(&bundle(",\"w9\":1")),
            Err(SealedError::UnknownKey(_))
        ));
        let missing = bundle("").replace("\"w1_q16\":1,", "");
        assert_eq!(
            SealedConfig::from_json(&missing).unwrap_err(),
            SealedError::MissingKey("w1_q16".into())
        );
        let float = bundle("").replace("\"w1_q16\":1", "\"w1_q16\":0.5");
        assert_eq!(
            SealedConfig::from_json(&float).unwrap_err(),
            SealedError::NotInteger("w1_q16".into())
        );
    }

    #[test]
    fn leak_scanner() {
        let keys = key_names();
        // Each case is assembled at runtime so this file itself stays clean.
        let k = "w1_q16";
        let leaks = [
            format!("let {k} = 3;"),
            format!("\"{k}\": 0.31"),
            format!("{k}: [1, 2]"),
            format!("{k} => \"x\""),
        ];
        for l in &leaks {
            assert_eq!(scan_for_leaks(l, &keys).len(), 1, "{l}");
        }
        let clean = [
            format!("set {k} in the sealed store"),
            format!("cfg.get(\"{k}\")"),
            format!("if {k} == x"),
            format!("my_{k}_x = 4"),
        ];
        for l in &clean {
            assert!(scan_for_leaks(l, &keys).is_empty(), "{l}");
        }
        let block =
            format!("// ff:synthetic-begin\nlet {k} = 3;\n// ff:synthetic-end\nlet {k} = 4;");
        assert_eq!(
            scan_for_leaks(&block, &keys),
            vec![Leak {
                line: 4,
                key: k.into()
            }]
        );
    }
}
