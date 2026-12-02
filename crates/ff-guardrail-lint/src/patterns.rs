//! Appendix B pattern table. This file is excluded from its own scan.
//! (pattern, required wording)

pub const EVERYWHERE: &[(&str, &str)] = &[
    (
        "patented",
        "\"patent pending\", and only after filing receipts exist",
    ),
    (
        "constant-time proof",
        "\"constant proof size and verification cost\"",
    ),
    (
        "1,200 gas",
        "measured or modeled verification gas per proof",
    ),
    ("1200 gas", "measured or modeled verification gas per proof"),
    (
        "gas per trade",
        "measured or modeled verification gas per proof (never per trade)",
    ),
    (
        "crucible is deterministic",
        "\"deterministic for the WebAssembly tier under a fixed engine and configuration\"",
    ),
    (
        "dark pool",
        "\"private from the public ledger and external observers\"",
    ),
    ("provably fair", "remove; state safety properties only"),
    ("biometric_panic", "arousal_index"),
    ("stress_index", "arousal_index"),
    ("emotion", "\"bounded physiological arousal index\""),
    ("2.4x", "\"bounded D5 multiplier\""),
    (
        "impenetrable",
        "remove; describe defensible technical scope",
    ),
    ("moat", "remove; describe defensible technical scope"),
];

/// Extra names forbidden inside `appendix-mirror/` (patent-facing code uses functional names).
pub const APPENDIX_MIRROR: &[(&str, &str)] = &[
    ("jev", "functional name, e.g. \"judgment provider\""),
    ("future flash", "functional name"),
    ("fee", "functional name, e.g. \"execution neighborhood\""),
    (
        "smart rpc firewall",
        "functional name, e.g. \"ingress quarantine\"",
    ),
];

/// Crate-graph rules: (crate prefix that must NOT be depended on, crates allowed to depend on it).
/// I1: deterministic crates never depend on judgment crates. D14/OD-6: nothing depends on economics.
/// I2: the hard-limit gate and limiter are depended on by nothing that also pulls judgment code.
/// I2 (Family 3): the limiter shares no code with aggregation or modulation; nothing in the
/// platform consumes Family 3 output while it is in shadow mode.
pub const FORBIDDEN_DEPS: &[(&str, &[&str])] = &[
    ("ff-judgment", &["ff-judgment"]),
    ("ff-economics", &[]),
    ("ff-hardgate", &[]),
    ("ff-f3-agg", &[]),
    ("ff-f3-limiter", &[]),
    ("ff-f3-terminal", &["ff-f3-agg"]),
];
